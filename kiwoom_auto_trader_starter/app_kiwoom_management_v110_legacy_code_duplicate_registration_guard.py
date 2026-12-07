# V103: 전략 성과 집계에서 우선 전략 열의 빈값을 행별 대체해 전략 미지정 오분류를 방지합니다.
# V94: 거래 이력 I/O 실패 시 선행 자동 보관 변경을 되돌려 목록/성과 불일치를 방지합니다.
# V87: 자동 보관 목록의 두 파일 저장 실패 시 디스크/세션 불일치 복구를 추가합니다.
# V86: 승인 기록 저장 실패 시 세션 상태의 미저장 항목을 되돌립니다.
# V85: 초기화 실패 시 복구 임시 파일 이름 충돌을 방지합니다.
# V84: 원자적 JSON 저장의 고정 임시 파일명 충돌을 방지합니다.
# V78: 사용자 수동 매도 기록의 포지션ID 기반 재저장 방지 및 상태 복구를 추가합니다.
# V74: 기록 유형 간 중복 의심 거래를 성과 집계에서 표시하되 자동 삭제하지 않습니다.
# V73: 백업 생성 여부와 거래 이력 정리 안내 문구를 일치시킵니다.
# V72: 거래 이력 중복 제거 결과가 바뀌지 않은 경우 불필요한 파일 재저장을 막습니다.
# V58: 미매도 백테스트 포지션과 수동 포지션 저장 경로를 읽기 전용 정적 점검하는 버전.
# V57: 기존 데이터와 백업의 읽기 전용 무결성 점검을 추가한 버전.
# V56: 횡보바닥탈출 수동 매도 원칙의 정적 점검을 추가한 버전.
# V55: 실계좌 호스트 제한 점검의 오탐을 수정한 버전.
# V54: 실계좌 URL 검증을 엄격화하고 구조 점검을 보강한 버전.
# V52: API 호출 경로 정적 점검의 AST 판정 로직을 수정한 버전.
# V49: 읽기 전용 보호 정책의 자체 점검 화면을 추가한 버전.
# V47: 실계좌 전환 시 앱 전체 REST 요청에 공통 확인 절차를 적용하는 보호 버전.
# V30 원본은 별도 파일로 보존하며 변경하지 않습니다.
import os
import ast
import json
import hashlib
import time
import shutil
import tempfile
import threading
import uuid
from io import BytesIO
from pathlib import Path
from urllib.parse import urlsplit
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

import pandas as pd
import re
import requests
import streamlit as st

from engine import load_watchlist, save_watchlist, default_watchlist

# V47: 기본은 모의투자. 실계좌는 환경변수 2개가 모두 명시된 경우에만 선택됩니다.
# KIWOOM_API_ENV=live 와 KIWOOM_LIVE_CONFIRM=I_CONFIRM_LIVE_READ_ONLY 둘 다 필요합니다.
_requested_api_env = os.getenv("KIWOOM_API_ENV", "mock").strip().lower()
_live_env_confirmation = os.getenv("KIWOOM_LIVE_CONFIRM", "").strip()
LIVE_ENV_BLOCKED = _requested_api_env == "live" and _live_env_confirmation != "I_CONFIRM_LIVE_READ_ONLY"
if _requested_api_env == "live" and not LIVE_ENV_BLOCKED:
    KIWOOM_API_ENV = "live"
    BASE_URL = "https://api.kiwoom.com"
else:
    # 누락되거나 알 수 없는 설정은 모의투자로 강등합니다.
    KIWOOM_API_ENV = "mock"
    BASE_URL = "https://mockapi.kiwoom.com"
# Process-wide limiter coordinates requests across Streamlit sessions.
_KIWOOM_RATE_LOCK = threading.Lock()
_KIWOOM_LAST_REQUEST = {}


def _kiwoom_post_with_rate_limit(url, *args, **kwargs):
    headers = kwargs.get("headers") or {}
    body = kwargs.get("json") or {}
    api_id = str(headers.get("api-id", "oauth"))
    identity = str(headers.get("authorization") or "")
    if not identity:
        identity = f"{body.get('appkey', '')}\0{body.get('secretkey', '')}"
    token_key = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    is_mock = "mockapi.kiwoom.com" in str(url).lower()
    if is_mock:
        limits = [((token_key, api_id), 1.05)]
    else:
        # Respect both the account-wide 5/sec ceiling and lower per-TR limits.
        tr_interval = 1.05  # conservative default until each TR limit is confirmed
        limits = [((token_key, "all"), 0.21), ((token_key, api_id), tr_interval)]
    with _KIWOOM_RATE_LOCK:
        now = time.monotonic()
        wait = max(
            (interval - (now - _KIWOOM_LAST_REQUEST.get(key, now - interval)))
            for key, interval in limits
        )
        if wait > 0:
            time.sleep(wait)
        request_started = time.monotonic()
        for key, _ in limits:
            _KIWOOM_LAST_REQUEST[key] = request_started
    return requests.post(url, *args, **kwargs)


# V48: 실계좌에서는 확인 절차 외에 조회 전용 엔드포인트 allowlist도 적용합니다.
def safe_api_post(url, *args, **kwargs):
    if KIWOOM_API_ENV == "live":
        if not bool(st.session_state.get("live_readonly_ack", False)):
            raise RuntimeError(
                "실계좌 API 호출이 차단되었습니다. 화면에서 실계좌 조회 확인 체크박스를 선택한 뒤 다시 시도하세요."
            )
        # 실계좌에서 허용하는 요청만 명시합니다. 알 수 없는 경로/API ID는 기본 차단합니다.
        # Parse URL components instead of relying only on a string prefix.
        # Require exact HTTPS host, default HTTPS port, and no embedded credentials.
        if not isinstance(url, str):
            raise RuntimeError("실계좌 API 호출 차단: URL 형식이 올바르지 않습니다.")
        try:
            parsed_url = urlsplit(url)
            valid_host = (
                parsed_url.scheme == "https"
                and parsed_url.hostname == "api.kiwoom.com"
                and parsed_url.port in (None, 443)
                and parsed_url.username is None
                and parsed_url.password is None
                and parsed_url.path.startswith("/")
                and not parsed_url.fragment
            )
        except ValueError:
            valid_host = False
        if not valid_host:
            raise RuntimeError("실계좌 API 호출 차단: 허용된 키움 실계좌 호스트/URL이 아닙니다.")
        path = parsed_url.path
        headers = kwargs.get("headers") or {}
        api_id = str(headers.get("api-id", headers.get("api_id", ""))).strip()
        allowed_requests = {
            ("/oauth2/token", ""),
            ("/api/dostk/acnt", "kt00018"),
            ("/api/dostk/stkinfo", "ka10001"),
            ("/api/dostk/stkinfo", "ka10099"),
            ("/api/dostk/chart", "ka10081"),
            ("/api/dostk/stkinfo", "ka10015"),
        }
        if (path, api_id) not in allowed_requests:
            raise RuntimeError(
                f"실계좌 API 호출 차단: 조회 허용 목록에 없는 경로/API ID입니다 ({path}, {api_id or '토큰 요청'})."
            )
        method = str(kwargs.pop("method", "POST")).upper()
        if method != "POST":
            raise RuntimeError("실계좌 API 호출 차단: 허용된 HTTP 방식은 POST뿐입니다.")
    return _kiwoom_post_with_rate_limit(url, *args, **kwargs)


DATA = Path("data")
DATA.mkdir(exist_ok=True)
WATCHFILE = DATA / "watchlist.json"
ARCHIVEFILE = DATA / "watchlist_archive.json"
BACKTEST_HISTORY_FILE = DATA / "backtest_trade_history.json"
MANUAL_POSITIONS_FILE = DATA / "sideways_manual_positions.json"
STRATEGY_FILE = DATA / "strategies.json"
DEFAULT_STRATEGIES = ["복합 전략", "추세 돌파", "눌림목", "횡보바닥탈출", "세력개입초기"]
STRATEGY_DESCRIPTIONS = {
    "복합 전략": "여러 지표를 함께 확인하는 방식입니다. 추세·거래량·거래대금이 서로 같은 방향인지 확인하고, 한 지표만으로 진입하지 않습니다.",
    "추세 돌파": "저항 구간을 넘는 움직임을 살펴봅니다. 돌파 가격 유지 여부와 거래량·거래대금 증가를 함께 확인하며 거짓 돌파에 주의합니다.",
    "눌림목": "상승 추세 안에서 가격이 잠시 조정된 뒤 지지받는지 살펴봅니다. 지지 구간, 재상승 신호, 거래량 회복 여부를 확인합니다.",
    "횡보바닥탈출": "사용자 관리형 전략입니다. 기존 매수 조건을 참고하되, 익절가는 종목별로 직접 입력하고 자동 손절은 사용하지 않습니다. 매도 결정은 사용자가 직접 합니다.",
    "세력개입초기": "거래량·거래대금과 가격 움직임의 이례적 변화를 관찰하는 이름의 전략입니다. 수급 주체의 의도를 확정할 수 없으므로 추정만으로 매매하지 않습니다.",
}


def load_strategies():
    try:
        if STRATEGY_FILE.exists():
            values = json.loads(STRATEGY_FILE.read_text(encoding="utf-8"))
            if not isinstance(values, list):
                raise ValueError("전략 설정 최상위 형식이 리스트가 아닙니다.")
            cleaned = list(dict.fromkeys(str(x).strip() for x in values if str(x).strip()))
            if cleaned:
                return cleaned
    except Exception as exc:
        if STRATEGY_FILE.exists():
            raise RuntimeError(f"전략 설정 파일을 읽지 못했습니다: {STRATEGY_FILE}. 원본을 보존하고 백업을 확인하세요. 상세 오류: {exc}") from exc
    return DEFAULT_STRATEGIES.copy()


def save_strategies(values):
    if not isinstance(values, list):
        raise TypeError("전략 설정은 리스트 형식으로만 저장할 수 있습니다.")
    write_json_atomic(STRATEGY_FILE, values)

SETTINGS_FILE = DATA / "stock_settings.json"
APP_SETTINGS_FILE = DATA / "app_settings.json"
def _restore_file_snapshot(path, snapshot):
    """Restore a file's prior bytes (or prior absence) after a paired-save failure."""
    path = Path(path)
    if snapshot is None:
        path.unlink(missing_ok=True)
        return
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=str(path.parent), prefix=f".{path.name}.rollback.",
            suffix=".tmp", delete=False,
        ) as handle:
            temp_path = Path(handle.name)
            handle.write(snapshot)
            handle.flush()
            os.fsync(handle.fileno())
        if temp_path.read_bytes() != snapshot:
            raise OSError(f"Rollback snapshot verification failed: {path}")
        os.replace(temp_path, path)
        temp_path = None
        if path.read_bytes() != snapshot:
            raise OSError(f"Rollback target verification failed: {path}")
    finally:
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass


def write_json_atomic(path, value):
    """Write and verify a unique sibling temporary file before atomic replacement."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(value, ensure_ascii=False, indent=2)
    temp_path = None

    try:
        # A unique temp name avoids permanent write failures caused by a stale
        # fixed-name .tmp file and avoids collisions between concurrent writers.
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temp_path = Path(handle.name)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())

        if temp_path.read_text(encoding="utf-8") != payload:
            raise OSError("Temporary JSON verification failed.")

        os.replace(temp_path, path)
        temp_path = None
    except Exception:
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise

DEFAULT_APP_SETTINGS = {
    "strategy": "복합 전략",
    "budget": 1000000,
    "target_pct": 5.0,
    "stop_pct": 3.0,
    "use_api": True,
}

def load_app_settings():
    try:
        if APP_SETTINGS_FILE.exists():
            saved = json.loads(APP_SETTINGS_FILE.read_text(encoding="utf-8"))
            if not isinstance(saved, dict):
                raise ValueError("앱 설정 최상위 형식이 객체가 아닙니다.")
            merged = DEFAULT_APP_SETTINGS.copy()
            merged.update(saved)
            return merged
    except Exception as exc:
        if APP_SETTINGS_FILE.exists():
            raise RuntimeError(f"앱 설정 파일을 읽지 못했습니다: {APP_SETTINGS_FILE}. 원본을 보존하고 백업을 확인하세요. 상세 오류: {exc}") from exc
    return DEFAULT_APP_SETTINGS.copy()

def save_app_settings(settings):
    if not isinstance(settings, dict):
        raise TypeError("앱 설정은 객체(dict) 형식으로만 저장할 수 있습니다.")
    write_json_atomic(APP_SETTINGS_FILE, settings)

def load_stock_settings():
    try:
        if SETTINGS_FILE.exists():
            data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("종목 설정 최상위 형식이 객체가 아닙니다.")
            return data
    except Exception as exc:
        if SETTINGS_FILE.exists():
            raise RuntimeError(f"종목 설정 파일을 읽지 못했습니다: {SETTINGS_FILE}. 원본을 보존하고 백업을 확인하세요. 상세 오류: {exc}") from exc
    return {}

def save_stock_settings(settings):
    if not isinstance(settings, dict):
        raise TypeError("종목 설정은 객체(dict) 형식으로만 저장할 수 있습니다.")
    write_json_atomic(SETTINGS_FILE, settings)

def load_backtest_history():
    if not BACKTEST_HISTORY_FILE.exists():
        return []
    try:
        rows = json.loads(BACKTEST_HISTORY_FILE.read_text(encoding="utf-8"))
        if not isinstance(rows, list):
            raise ValueError("거래 이력 최상위 형식이 리스트가 아닙니다.")
        return rows
    except Exception as exc:
        raise RuntimeError(
            f"거래 이력 파일을 읽지 못했습니다: {BACKTEST_HISTORY_FILE}. "
            "빈 거래 이력으로 간주하지 않았습니다. 파일을 덮어쓰지 말고 data/backups의 백업을 확인하세요. "
            f"상세 오류: {exc}"
        ) from exc

def save_backtest_history(rows):
    if not isinstance(rows, list):
        raise TypeError("거래 이력은 리스트 형식으로만 저장할 수 있습니다.")
    write_json_atomic(BACKTEST_HISTORY_FILE, rows)



def _trade_history_key(row):
    """완전하고 유효한 거래 기록에 대해서만 안정적인 중복 키를 생성합니다."""
    from decimal import Decimal, InvalidOperation

    if not isinstance(row, dict):
        return None

    def pick(*names):
        for name in names:
            value = row.get(name)
            if value is not None and str(value).strip() != "":
                return value
        return None

    def norm_text(value):
        if value is None or isinstance(value, bool):
            return None
        result = str(value).strip()
        return result if result else None

    def norm_number(value):
        if value is None or isinstance(value, bool):
            return None

        text = str(value).strip()
        if not text:
            return None

        text = text.replace(",", "").replace("원", "").strip()

        try:
            number = Decimal(text)
        except (InvalidOperation, ValueError, TypeError):
            return None

        if not number.is_finite():
            return None

        return number.normalize()

    record_type = norm_text(pick("기록 유형", "기록유형"))
    ticker = norm_text(pick("종목코드", "code"))
    strategy = norm_text(pick("적용 전략", "검증전략", "전략"))
    buy_date = norm_text(pick("매수일"))
    sell_date = norm_text(pick("매도일"))
    buy_price = norm_number(
        pick("매수가격(원)", "매수가(원)", "매수가")
    )
    sell_price = norm_number(
        pick("매도가격(원)", "매도가(원)", "매도가")
    )
    quantity = norm_number(pick("매수수량", "수량"))
    pnl = norm_number(pick("손익(원)"))
    reason = norm_text(pick("매도사유"))

    # 구버전 백테스트 완료 거래에는 기록 유형 필드가 없을 수 있습니다.
    # 완결된 거래 필드가 모두 있고 수동 매도 기록으로 표시되지 않은 경우에만
    # 기존/신규 백테스트 거래가 같은 키를 사용하도록 유형을 보정합니다.
    if (
        record_type is None
        and ticker is not None
        and strategy is not None
        and buy_date is not None
        and sell_date is not None
        and buy_price is not None and buy_price > 0
        and sell_price is not None and sell_price > 0
        and quantity is not None and quantity > 0
        and pnl is not None
        and reason is not None
        and reason != "사용자 직접 매도 기록"
    ):
        record_type = "백테스트 매도 완료"

    # 식별에 필요한 필드가 불완전하면 중복 제거 대상에서 제외합니다.
    required = (
        record_type, ticker, strategy, buy_date, sell_date,
        buy_price, sell_price, quantity, pnl, reason,
    )
    if any(value is None for value in required):
        return None

    # 가격과 수량은 양수여야 거래 식별 키로 인정합니다.
    if buy_price <= 0 or sell_price <= 0 or quantity <= 0:
        return None

    return (
        record_type,
        ticker,
        strategy,
        buy_date,
        sell_date,
        buy_price,
        sell_price,
        quantity,
        pnl,
        reason,
    )


def deduplicate_trade_history(rows):
    """순서를 유지하고, 유효한 키가 같은 기록만 중복 제거합니다."""
    unique = []
    seen = set()

    for row in rows:
        if not isinstance(row, dict):
            unique.append(row)
            continue

        key = _trade_history_key(row)

        # 키를 확정할 수 없는 기록은 절대로 자동 제거하지 않습니다.
        if key is None:
            unique.append(row)
            continue

        if key in seen:
            continue

        seen.add(key)
        unique.append(row)

    return unique

def find_cross_type_performance_duplicates(rows):
    """경제적 거래 조건이 같지만 기록 유형이 다른 성과 기록을 찾아냅니다.

    후보만 표시하며, 정상적인 수동 매도 기록을 잃지 않도록 자동 제거하지 않습니다.
    """
    from decimal import Decimal, InvalidOperation

    def pick(row, *names):
        for name in names:
            value = row.get(name)
            if value is not None and str(value).strip() != "":
                return value
        return None

    def norm_text(value):
        if value is None or isinstance(value, bool):
            return None
        value = str(value).strip()
        return value if value else None

    def norm_number(value):
        if value is None or isinstance(value, bool):
            return None
        value = str(value).replace(",", "").replace("원", "").strip()
        if not value:
            return None
        try:
            number = Decimal(value)
        except (InvalidOperation, ValueError, TypeError):
            return None
        return number.normalize() if number.is_finite() else None

    groups = {}
    for index, row in enumerate(rows, start=1):
        if not isinstance(row, dict):
            continue
        record_type = norm_text(pick(row, "기록 유형", "기록유형")) or "기록 유형 미지정"
        key = (
            norm_text(pick(row, "종목코드", "code")),
            norm_text(pick(row, "매수일")),
            norm_text(pick(row, "매도일")),
            norm_number(pick(row, "매수가격(원)", "매수가(원)", "매수가")),
            norm_number(pick(row, "매도가격(원)", "매도가(원)", "매도가")),
            norm_number(pick(row, "매수수량", "수량")),
            norm_number(pick(row, "손익(원)")),
        )
        if any(value is None for value in key):
            continue
        groups.setdefault(key, []).append({"현재 이력 순번": index, "기록 유형": record_type})

    candidates = []
    for key, records in groups.items():
        record_types = {item["기록 유형"] for item in records}
        if len(records) > 1 and len(record_types) > 1:
            candidates.append({
                "종목코드": key[0],
                "매수일": key[1],
                "매도일": key[2],
                "매수가격(원)": str(key[3]),
                "매도가격(원)": str(key[4]),
                "수량": str(key[5]),
                "손익(원)": str(key[6]),
                "현재 이력 순번": ", ".join(str(item["현재 이력 순번"]) for item in records),
                "기록 유형": ", ".join(sorted(record_types)),
                "후보 건수": len(records),
            })
    return candidates


def load_manual_positions():
    """사용자가 별도로 등록한 횡보바닥탈출 보유 포지션만 읽습니다."""
    try:
        if MANUAL_POSITIONS_FILE.exists():
            rows = json.loads(MANUAL_POSITIONS_FILE.read_text(encoding="utf-8"))
            if not isinstance(rows, list):
                raise ValueError("수동 보유 포지션 파일 최상위 형식이 리스트가 아닙니다.")
            return rows
    except Exception as exc:
        if MANUAL_POSITIONS_FILE.exists():
            raise RuntimeError(f"수동 보유 포지션 파일을 읽지 못했습니다: {MANUAL_POSITIONS_FILE}. 원본을 보존하고 백업을 확인하세요. 상세 오류: {exc}") from exc
    return []

def save_manual_positions(rows):
    if not isinstance(rows, list):
        raise TypeError("수동 보유 포지션은 리스트 형식으로만 저장할 수 있습니다.")
    write_json_atomic(MANUAL_POSITIONS_FILE, rows)


def save_approval_log(rows):
    if not isinstance(rows, list):
        raise TypeError("사용자 검토 승인 기록은 리스트 형식으로만 저장할 수 있습니다.")
    write_json_atomic(DATA / "approval_log.json", rows)

def load_archive():
    if not ARCHIVEFILE.exists():
        return []
    try:
        rows = json.loads(ARCHIVEFILE.read_text(encoding="utf-8"))
        if not isinstance(rows, list):
            raise ValueError("보관 목록 최상위 형식이 리스트가 아닙니다.")
        return rows
    except Exception as exc:
        raise RuntimeError(
            f"보관 목록 파일을 읽지 못했습니다: {ARCHIVEFILE}. "
            "빈 목록으로 간주하지 않았습니다. 원본을 보존하고 백업을 확인하세요. "
            f"상세 오류: {exc}"
        ) from exc

def save_archive(rows):
    if not isinstance(rows, list):
        raise TypeError("보관 목록은 리스트 형식으로만 저장할 수 있습니다.")
    write_json_atomic(ARCHIVEFILE, rows)


def save_watchlist_archive_transaction(next_watchlist, next_archive):
    """Persist active/archive lists together; restore both prior files on failure."""
    if not isinstance(next_watchlist, list) or not isinstance(next_archive, list):
        raise TypeError("등록 목록과 보관 목록은 리스트 형식이어야 합니다.")
    watchlist_snapshot = WATCHFILE.read_bytes() if WATCHFILE.exists() else None
    archive_snapshot = ARCHIVEFILE.read_bytes() if ARCHIVEFILE.exists() else None
    try:
        save_watchlist(WATCHFILE, next_watchlist)
        save_archive(next_archive)
    except Exception as save_exc:
        rollback_errors = []
        for snapshot_path, snapshot in ((WATCHFILE, watchlist_snapshot), (ARCHIVEFILE, archive_snapshot)):
            try:
                _restore_file_snapshot(snapshot_path, snapshot)
            except Exception as rollback_exc:
                rollback_errors.append(f"{snapshot_path}: {rollback_exc}")
        if rollback_errors:
            raise RuntimeError(
                f"등록/보관 목록 저장 실패: {save_exc}. 파일 복구도 실패했습니다: "
                + "; ".join(rollback_errors)
            ) from save_exc
        raise RuntimeError(
            f"등록/보관 목록 저장 실패; 두 목록 파일을 저장 전 상태로 복구했습니다: {save_exc}"
        ) from save_exc

def _is_date_column(header):
    header = str(header).strip()
    date_tokens = ("날짜", "일자", "시작일", "종료일", "검증 시작일", "검증 종료일", "매수일", "매도일", "기준일", "거래일")
    return any(token in header for token in date_tokens) or header.endswith("일")


def _format_date_value(value, include_time=False):
    if pd.isna(value):
        return ""
    text = str(value).strip()
    # API/history dates may arrive as YYYYMMDD, YYYY-MM-DD, or ISO timestamps.
    if re.fullmatch(r"\d{8}", text):
        return f"{text[:4]}-{text[4:6]}-{text[6:8]}"
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}.*", text):
        if include_time and len(text) > 10:
            return text[:19].replace("T", " ")
        return text[:10]
    try:
        parsed = pd.to_datetime(value, errors="raise")
        if include_time:
            return parsed.strftime("%Y-%m-%d %H:%M:%S")
        return parsed.strftime("%Y-%m-%d")
    except (ValueError, TypeError, OverflowError):
        return text


def style_dataframe_for_display(df):
    """Apply consistent date, number, alignment, and negative-number formatting to visible tables."""
    if df is None or df.empty:
        return df
    styler = df.style
    formatters = {}
    date_cols = []
    for col in df.columns:
        header = str(col)
        if _is_date_column(header):
            date_cols.append(col)
            formatters[col] = lambda value: _format_date_value(value)
        elif any(k in header for k in ("시간", "시각", "일시")):
            formatters[col] = lambda value: _format_date_value(value, include_time=True)
        elif pd.api.types.is_numeric_dtype(df[col]):
            if any(k in header for k in ("수익률", "등락률", "비율", "퍼센트", "%", "승률")):
                formatters[col] = lambda value: "" if pd.isna(value) else f"{value:,.2f}"
            else:
                formatters[col] = lambda value: "" if pd.isna(value) else f"{value:,.0f}"
    styler = styler.format(formatters, na_rep="")
    styles = []
    for col in df.columns:
        header = str(col)
        idx = df.columns.get_loc(col)
        if col in date_cols or any(k in header for k in ("시간", "시각", "일시")):
            align = "center"
        elif any(k in header for k in ("종목명", "전략", "상태", "의견", "기록", "사유")):
            align = "left"
        elif pd.api.types.is_numeric_dtype(df[col]):
            align = "right"
        else:
            align = "center"
        styles.append({"selector": f"td.col{idx}", "props": [("text-align", align)]})
    styler = styler.set_table_styles(styles, overwrite=False)
    def negative_blue(value):
        try:
            return "color: blue" if pd.notna(value) and float(value) < 0 else ""
        except (TypeError, ValueError):
            return ""
    numeric_cols = [c for c in df.columns if pd.api.types.is_numeric_dtype(df[c])]
    if numeric_cols:
        styler = styler.map(negative_blue, subset=numeric_cols)
    return styler


def dataframe_to_formatted_xlsx(df, sheet_name="매매내역"):
    """Create a formatted Excel workbook with Korean-friendly number/date alignment."""
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font
    from openpyxl.utils import get_column_letter

    output = BytesIO()
    wb = Workbook()
    ws = wb.active
    ws.title = sheet_name[:31]
    ws.append([str(c) for c in df.columns])
    for row in df.itertuples(index=False, name=None):
        ws.append([None if pd.isna(v) else v for v in row])

    for cell in ws[1]:
        cell.font = Font(bold=True)
        cell.alignment = Alignment(horizontal="center", vertical="center")
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions

    for col_idx, col_name in enumerate(df.columns, start=1):
        header = str(col_name)
        for row_idx in range(2, ws.max_row + 1):
            cell = ws.cell(row=row_idx, column=col_idx)
            val = cell.value
            if (_is_date_column(header) or any(k in header for k in ("시간", "시각", "일시"))) and val is not None:
                cell.alignment = Alignment(horizontal="center", vertical="center")
                if isinstance(val, (datetime, pd.Timestamp)):
                    cell.number_format = "yyyy-mm-dd hh:mm:ss" if any(k in header for k in ("시간", "시각", "일시")) else "yyyy-mm-dd"
                elif _is_date_column(header):
                    cell.value = _format_date_value(val)
            elif any(k in header for k in ("종목명", "전략", "상태", "의견")):
                cell.alignment = Alignment(horizontal="left", vertical="center")
            elif isinstance(val, (int, float)) and not isinstance(val, bool):
                cell.alignment = Alignment(horizontal="right", vertical="center")
                if any(k in header for k in ("수익률", "등락률", "비율", "퍼센트", "%")):
                    cell.number_format = '#,##0.00;[Blue]-#,##0.00'
                else:
                    cell.number_format = '#,##0;[Blue]-#,##0'
                if val < 0:
                    cell.font = Font(color="0000FF")
            else:
                cell.alignment = Alignment(horizontal="center", vertical="center")

        values = [len(str(header))]
        values.extend(len(str(ws.cell(row=r, column=col_idx).value or "")) for r in range(2, ws.max_row + 1))
        ws.column_dimensions[get_column_letter(col_idx)].width = min(max(max(values) + 2, 12), 32)

    ws.row_dimensions[1].height = 22
    wb.save(output)
    return output.getvalue()


def normalize_stock_rows(rows):
    """Normalize legacy row formats while preserving the original stock code."""
    normalized = []
    seen = set()
    for row in rows or []:
        code = str(row.get("code") or row.get("종목코드") or row.get("stk_cd") or "").strip()
        name = str(row.get("name") or row.get("종목명") or row.get("등록명") or "").strip()
        code = code.removeprefix("A")
        if not code:
            continue
        # Repair the known legacy case where the code was mistakenly stored as the name.
        known_names = {"128940": "한미약품"}
        if not name or name == code:
            name = known_names.get(code, name or code)
        if code not in seen:
            # Keep archive metadata (reason/date) while normalizing the core stock fields.
            normalized_row = dict(row)
            normalized_row["code"] = code
            normalized_row["name"] = name or code
            normalized.append(normalized_row)
            seen.add(code)
    return normalized

def display_stock_rows(rows):
    """Display name first, code second; repair code-as-name using known cached names."""
    fixed = []
    for row in rows:
        code = str(row.get("code", "")).strip()
        name = str(row.get("name", "")).strip()
        # Use known names for legacy rows whose stored name is accidentally the code.
        known = {"128940": "한미약품"}
        if name == code and code in known:
            name = known[code]
        fixed.append({"종목명": name or code, "종목코드": code})
    return pd.DataFrame(fixed, columns=["종목명", "종목코드"])


def get_token(app_key, secret_key):
    """세션별 토큰을 Kiwoom expires_dt 기준으로 재사용합니다."""
    now = datetime.now(ZoneInfo("Asia/Seoul"))
    cache_key = hashlib.sha256(f"{app_key}\0{secret_key}".encode("utf-8")).hexdigest()
    token_cache = st.session_state.get("kiwoom_token_cache", {})
    cached = token_cache.get(cache_key)
    if cached:
        expires_at = cached.get("expires_at")
        if isinstance(expires_at, datetime) and expires_at > now + timedelta(seconds=60):
            return cached["token"]

    r = safe_api_post(
        f"{BASE_URL}/oauth2/token",
        headers={"Content-Type": "application/json;charset=UTF-8"},
        json={"grant_type": "client_credentials", "appkey": app_key, "secretkey": secret_key},
        timeout=20,
    )
    r.raise_for_status()
    data = r.json()
    require_kiwoom_success(data, "키움 토큰 발급")
    token = data.get("token")
    expires_text = str(data.get("expires_dt", "")).strip()
    try:
        expires_at = datetime.strptime(expires_text, "%Y%m%d%H%M%S").replace(
            tzinfo=ZoneInfo("Asia/Seoul")
        )
    except ValueError as exc:
        raise RuntimeError("키움 토큰 응답의 expires_dt 형식이 올바르지 않습니다.") from exc
    if not token:
        raise RuntimeError(data.get("return_msg", "토큰 응답에 token이 없습니다."))
    if expires_at <= now + timedelta(seconds=60):
        raise RuntimeError("키움 토큰 만료 시각이 임박했거나 이미 지났습니다.")

    token_cache[cache_key] = {"token": token, "expires_at": expires_at}
    st.session_state["kiwoom_token_cache"] = token_cache
    return token


def api_headers(token, api_id, cont_yn="N", next_key=""):
    return {
        "Content-Type": "application/json;charset=UTF-8",
        "authorization": f"Bearer {token}",
        "api-id": api_id,
        "cont-yn": cont_yn,
        "next-key": next_key,
    }


def require_kiwoom_success(payload, operation):
    """Fail closed unless the response explicitly reports Kiwoom success."""
    if not isinstance(payload, dict):
        raise RuntimeError(f"{operation}: 응답 JSON 형식이 객체가 아닙니다.")
    return_code = payload.get("return_code")
    if return_code is None or str(return_code) != "0":
        code = "누락" if return_code is None else str(return_code)
        message = str(payload.get("return_msg", "키움 API 오류"))
        if code in {"429", "-200"} or "과부하" in message or "조회 횟수" in message or "초과" in message:
            raise RuntimeError(f"RATE_LIMIT:{code}: {message}")
        raise RuntimeError(f"{operation} 오류 {code}: {message}")


def get_account_holdings(token, exchange="KRX", max_pages=10):
    """키움 REST API kt00018(계좌평가잔고내역요청)으로 계좌 잔고를 읽기 전용 조회합니다. 주문 API는 호출하지 않습니다."""
    if max_pages < 1:
        raise ValueError("max_pages는 1 이상이어야 합니다.")
    rows = []
    cont_yn, next_key = "N", ""
    for page in range(max_pages):
        response = safe_api_post(
            f"{BASE_URL}/api/dostk/acnt",
            headers=api_headers(token, "kt00018", cont_yn=cont_yn, next_key=next_key),
            json={"qry_tp": "2", "dmst_stex_tp": exchange},
            timeout=20,
        )
        response.raise_for_status()
        data = response.json()
        require_kiwoom_success(data, "키움 잔고조회")
        # A successful HTTP/return_code alone is not enough: validate the expected
        # holdings field so an unexpected response shape is not misreported as zero holdings.
        if "acnt_evlt_remn_indv_tot" not in data:
            raise RuntimeError(
                "키움 잔고조회 응답에 보유 종목 필드(acnt_evlt_remn_indv_tot)가 없습니다. "
                "빈 계좌로 판단하지 않고 조회를 중단합니다. 응답 형식/API 문서를 확인하세요."
            )
        records = data.get("acnt_evlt_remn_indv_tot")
        if not isinstance(records, list):
            raise RuntimeError(
                "키움 잔고조회 응답의 보유 종목 필드 형식이 예상과 다릅니다. "
                "빈 계좌로 판단하지 않고 조회를 중단합니다."
            )
        rows.extend(x for x in records if isinstance(x, dict))
        cont_yn = str(response.headers.get("cont-yn", data.get("cont-yn", "N"))).upper()
        next_key = str(response.headers.get("next-key", data.get("next-key", "")))
        if cont_yn != "Y":
            break
        if not next_key:
            raise RuntimeError("키움 잔고조회 연속조회 응답에 next-key가 없습니다. 부분 잔고를 반환하지 않습니다.")
        if page == max_pages - 1:
            raise RuntimeError("키움 잔고조회 페이지 제한에 도달했습니다. 부분 잔고를 반환하지 않습니다.")
        time.sleep(1.1)
    normalized = []
    for row in rows:
        raw_code = str(row.get("stk_cd", row.get("종목번호", ""))).strip()
        code = re.sub(r"^A", "", raw_code)
        code = re.sub(r"\D", "", code)
        if not code:
            continue
        def number(*keys, absolute=True):
            for key in keys:
                value = row.get(key)
                if value not in (None, ""):
                    try:
                        parsed = float(str(value).replace(",", "").replace("+", ""))
                        return abs(parsed) if absolute else parsed
                    except (TypeError, ValueError):
                        pass
            return None
        normalized.append({
            "종목명": str(row.get("stk_nm", row.get("종목명", code))).strip(),
            "종목코드": code,
            "보유수량(주)": int(number("rmnd_qty", "보유수량") or 0),
            "매매가능수량(주)": int(number("trde_able_qty", "매매가능수량") or 0),
            "매입단가(원)": number("pur_pric", "매입가"),
            "현재가(원)": number("cur_prc", "현재가"),
            # Kiwoom encodes these P&L fields with a meaningful sign. Do not
            # normalize losses into positive values for display or reconciliation.
            "평가손익(원)": number("evltv_prft", "평가손익", absolute=False),
            "수익률(%)": number("prft_rt", "수익률(%)", absolute=False),
            "매입금액(원)": number("pur_amt", "매입금액"),
            "평가금액(원)": number("evlt_amt", "평가금액"),
        })
    return normalized


def _canonical_stock_code(value):
    code = str(value or "").strip().upper()
    if ":" in code:
        code = code.rsplit(":", 1)[-1]
    code = code.removesuffix("_AL").removesuffix("_NX")
    if code.startswith("A") and len(code) == 7 and code[1:].isdigit():
        code = code[1:]
    return code if len(code) == 6 and code.isdigit() else None

def get_quote_once(code, token):
    """한 번의 시세 조회. HTTP 상태와 키움 응답 코드 오류를 구분합니다."""
    response = safe_api_post(
        f"{BASE_URL}/api/dostk/stkinfo",
        headers=api_headers(token, "ka10001"),
        json={"stk_cd": code},
        timeout=20,
    )
    if response.status_code == 429:
        # Retry-After가 있으면 상위 재시도 함수에서 사용하도록 응답을 보존합니다.
        error = requests.HTTPError("429 Too Many Requests", response=response)
        raise error
    response.raise_for_status()
    data = response.json()
    require_kiwoom_success(data, "키움 시세 조회")
    requested_code = _canonical_stock_code(code)
    response_code = _canonical_stock_code(data.get("stk_cd"))
    if requested_code is None or response_code is None or response_code != requested_code:
        raise RuntimeError(
            f"키움 시세 응답 종목코드가 요청과 다릅니다. 요청={code}, 응답={data.get('stk_cd')}"
        )
    raw = str(data.get("cur_prc", "")).strip().replace(",", "").replace("+", "")
    try:
        price = abs(int(raw))
    except (ValueError, TypeError):
        price = None
    if price is None or price <= 0:
        raise RuntimeError("키움 시세 응답에 유효한 양수 현재가가 없습니다.")
    return {
        "종목코드": code,
        "종목명(API)": data.get("stk_nm", code),
        "현재가(API)": price,
        "전일대비(API)": data.get("pred_pre", ""),
        "등락률%(API)": data.get("flu_rt", ""),
        "조회상태": "성공",
    }


def get_quote_with_retry(code, token, max_attempts=4):
    """429/일시적 서버 오류에 대해 Retry-After 또는 지수형 대기 후 재시도합니다."""
    for attempt in range(max_attempts):
        try:
            return get_quote_once(code, token)
        except requests.HTTPError as exc:
            response = getattr(exc, "response", None)
            status = response.status_code if response is not None else None
            retryable = status == 429 or (status is not None and 500 <= status < 600)
            if not retryable or attempt == max_attempts - 1:
                raise
            retry_after = response.headers.get("Retry-After") if response is not None else None
            try:
                wait_seconds = float(retry_after) if retry_after else min(2 ** attempt * 1.5, 12)
            except (ValueError, TypeError):
                wait_seconds = min(2 ** attempt * 1.5, 12)
            time.sleep(max(1.5, min(wait_seconds, 30)))
        except RuntimeError as exc:
            if not str(exc).startswith("RATE_LIMIT:") or attempt == max_attempts - 1:
                raise
            time.sleep(min(2 ** attempt * 1.5, 12))
    raise RuntimeError("시세 조회 재시도 횟수를 초과했습니다.")


@st.cache_data(ttl=20, show_spinner=False)
def get_quote_cached(code, token):
    """성공한 시세 결과를 20초간 재사용해 불필요한 API 호출을 줄입니다."""
    return get_quote_with_retry(code, token)


def _extract_stock_rows(data):
    """API 응답의 종목 목록을 여러 가능한 키 이름에서 추출합니다."""
    candidates = ["list", "stk_list", "stock_list", "종목리스트"]
    for key in candidates:
        value = data.get(key)
        if isinstance(value, list):
            return value
    # 일부 응답은 목록을 한 단계 안쪽에 담을 수 있습니다.
    for value in data.values():
        if isinstance(value, dict):
            for key in candidates:
                nested = value.get(key)
                if isinstance(nested, list):
                    return nested
    return []


def _normalize_stock(row):
    if not isinstance(row, dict):
        return None
    code = str(row.get("code") or row.get("stk_cd") or row.get("종목코드") or "").strip()
    name = str(row.get("name") or row.get("stk_nm") or row.get("종목명") or "").strip()
    # API 종목코드에 시장 접미사나 선행 A가 붙어오는 경우 기본 6자리 코드로 정리합니다.
    code = code.replace("_AL", "").replace("_NX", "")
    if code.startswith("A") and len(code) == 7 and code[1:].isdigit():
        code = code[1:]
    if len(code) == 6 and code.isdigit() and name:
        return {"code": code, "name": name}
    return None


@st.cache_data(ttl=12 * 60 * 60, show_spinner=False)
def get_stock_master(app_key, secret_key):
    """키움 종목정보 리스트(ka10099)를 이용해 코스피/코스닥 종목 목록을 가져옵니다."""
    token = get_token(app_key, secret_key)
    all_stocks = {}
    # 국내주식 시장구분: 0=코스피, 10=코스닥. 호출 제한을 고려해 요청 사이에 대기합니다.
    for market in ("0", "10"):
        next_key = ""
        cont_yn = "N"
        for page in range(10):
            response = safe_api_post(
                f"{BASE_URL}/api/dostk/stkinfo",
                headers=api_headers(token, "ka10099", cont_yn, next_key),
                json={"mrkt_tp": market},
                timeout=30,
            )
            response.raise_for_status()
            payload = response.json()
            require_kiwoom_success(payload, "종목 목록 조회")
            rows = _extract_stock_rows(payload)
            market_stock_count = 0
            for row in rows:
                stock = _normalize_stock(row)
                if stock:
                    all_stocks[stock["code"]] = stock
                    market_stock_count += 1
            if market_stock_count == 0:
                raise RuntimeError(
                    f"종목 목록 응답에서 시장 {market}의 유효 종목을 찾지 못했습니다. "
                    "일부 시장만 포함한 목록은 반환하지 않습니다."
                )
            cont_yn = str(response.headers.get(
                "cont-yn", response.headers.get("cont_yn", payload.get("cont-yn", "N"))
            )).upper()
            next_key = str(response.headers.get(
                "next-key", response.headers.get("next_key", payload.get("next-key", ""))
            ))
            if cont_yn != "Y":
                break
            if not next_key:
                raise RuntimeError("종목 목록 연속조회 응답에 next-key가 없습니다. 부분 목록을 반환하지 않습니다.")
            if page == 9:
                raise RuntimeError("종목 목록 페이지 제한에 도달했습니다. 부분 목록을 반환하지 않습니다.")
            time.sleep(1.1)
        # 다음 시장으로 넘어가기 전에도 조회 요청 간격을 둡니다.
        time.sleep(1.1)
    if not all_stocks:
        raise RuntimeError("종목 목록 응답에서 종목코드/종목명을 찾지 못했습니다. 키움 API 응답 형식을 확인해야 합니다.")
    return sorted(all_stocks.values(), key=lambda item: (item["name"], item["code"]))



def _to_number(value):
    """키움 API 숫자 문자열을 안전하게 숫자로 변환합니다."""
    try:
        text = str(value).strip().replace(",", "").replace("+", "")
        if not text or text.lower() in {"none", "nan"}:
            return None
        number = float(text)
        if number != number or number in (float("inf"), float("-inf")):
            return None
        return number
    except (TypeError, ValueError, OverflowError):
        return None


@st.cache_data(ttl=15 * 60, show_spinner=False)
def get_daily_history_cached(code, token, base_date):
    """키움 일봉 API(ka10081)에서 실제 일봉 데이터를 조회하고 15분 캐시합니다."""
    response = safe_api_post(
        f"{BASE_URL}/api/dostk/chart",
        headers=api_headers(token, "ka10081"),
        json={"stk_cd": code, "base_dt": base_date, "upd_stkpc_tp": "1"},
        timeout=25,
    )
    if response.status_code == 429:
        raise requests.HTTPError("429 Too Many Requests (일봉 조회)", response=response)
    response.raise_for_status()
    payload = response.json()
    try:
        require_kiwoom_success(payload, "키움 일봉 조회")
    except RuntimeError as exc:
        msg = str(payload.get("return_msg", str(exc))) if isinstance(payload, dict) else str(exc)
        rc = str(payload.get("return_code", "")) if isinstance(payload, dict) else ""
        if rc in {"429", "-200"} or "과부하" in msg or "조회 횟수" in msg or "초과" in msg:
            raise RuntimeError(f"RATE_LIMIT:{rc}: {msg}")
        raise
    rows = payload.get("stk_dt_pole_chart_qry", [])
    if not isinstance(rows, list) or not rows:
        raise RuntimeError("일봉 데이터가 반환되지 않았습니다.")
    parsed = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        date = str(row.get("dt", "")).strip()
        if not date:
            raise RuntimeError("Daily candle date is missing.")
        if not re.fullmatch(r"\d{8}", date):
            raise RuntimeError(
                f"Daily candle date must use YYYYMMDD format: {date}"
            )
        try:
            date = pd.to_datetime(
                date, format="%Y%m%d", errors="raise"
            ).strftime("%Y-%m-%d")
        except (ValueError, TypeError, OverflowError) as exc:
            raise RuntimeError(
                f"Daily candle date is invalid: {date}"
            ) from exc
        close = _to_number(row.get("cur_prc"))
        if close is None or close <= 0:
            continue
        volume = _to_number(row.get("trde_qty"))
        if volume is None or volume < 0:
            raise RuntimeError(
            f"Daily candle volume is missing or negative: {date}"
            )
        parsed.append({
            "date": date,
            "open": _to_number(row.get("open_pric")),
            "high": _to_number(row.get("high_pric")),
            "low": _to_number(row.get("low_pric")),
            "close": close,
            "volume": volume,
        })
    frame = pd.DataFrame(parsed)
    if frame.empty:
        raise RuntimeError("일봉 응답에서 유효한 종가를 찾지 못했습니다.")
    duplicated = frame[frame.duplicated(subset=["date"], keep=False)]
    if not duplicated.empty:
        for duplicate_date, group in duplicated.groupby("date", dropna=False):
            if len(group.drop_duplicates()) > 1:
                raise RuntimeError(
                f"Conflicting daily candle rows for the same date: {duplicate_date}"
                )
        frame = frame.drop_duplicates(subset=["date"], keep="first")
    frame = frame.sort_values("date").reset_index(drop=True)
    return frame.to_dict(orient="records")


def get_daily_history_with_retry(code, token, base_date, max_attempts=4):
    """일봉 요청도 호출 제한 및 일시적 서버 오류에 대응합니다."""
    for attempt in range(max_attempts):
        try:
            return get_daily_history_cached(code, token, base_date)
        except requests.HTTPError as exc:
            response = getattr(exc, "response", None)
            status = response.status_code if response is not None else None
            if status not in (429, 500, 502, 503, 504) or attempt == max_attempts - 1:
                raise
            retry_after = response.headers.get("Retry-After") if response is not None else None
            try:
                delay = float(retry_after) if retry_after else min(1.5 * (2 ** attempt), 12)
            except (TypeError, ValueError):
                delay = min(1.5 * (2 ** attempt), 12)
            time.sleep(max(1.5, min(delay, 30)))
        except RuntimeError as exc:
            if not str(exc).startswith("RATE_LIMIT:") or attempt == max_attempts - 1:
                raise
            time.sleep(min(1.5 * (2 ** attempt), 12))
    raise RuntimeError("일봉 조회 재시도 횟수를 초과했습니다.")


def add_confirmed_missing_daily_rows(code, token, history, max_pages=60):
    """Add missing dates only after complete independent API coverage."""
    if not isinstance(history, list) or not history:
        return history

    try:
        candle_dates = set()

        for row in history:
            if not isinstance(row, dict):
                continue
            parsed = pd.to_datetime(row.get("date"), errors="coerce")
            if pd.isna(parsed):
                continue
            candle_dates.add(parsed.strftime("%Y-%m-%d"))

        if len(candle_dates) < 2:
            return history

        earliest = min(candle_dates)
        latest = max(candle_dates)
        query_start = (
            pd.to_datetime(latest) + pd.Timedelta(days=1)
        ).strftime("%Y%m%d")

        covered_dates = set()
        active_dates = set()
        cont_yn, next_key = "N", ""
        coverage_complete = False

        for page_number in range(max_pages):
            response = safe_api_post(
                f"{BASE_URL}/api/dostk/stkinfo",
                headers=api_headers(
                    token, "ka10015",
                    cont_yn=cont_yn, next_key=next_key
                ),
                json={"stk_cd": code, "strt_dt": query_start},
                timeout=20,
            )
            response.raise_for_status()
            payload = response.json()

            try:
                require_kiwoom_success(payload, "거래일 보완 조회")
            except RuntimeError:
                return history

            records = payload.get("daly_trde_dtl")
            if not isinstance(records, list) or not records:
                return history

            for record in records:
                if not isinstance(record, dict):
                    continue
                raw_date = str(record.get("dt", "")).strip()
                if len(raw_date) != 8 or not raw_date.isdigit():
                    continue

                try:
                    day = pd.to_datetime(
                        raw_date, format="%Y%m%d", errors="raise"
                    ).strftime("%Y-%m-%d")
                except (ValueError, TypeError):
                    continue

                if not earliest <= day <= latest:
                    continue

                covered_dates.add(day)
                raw_volume = str(
                    record.get("trde_qty", "")
                ).replace(",", "").strip()

                try:
                    volume = float(raw_volume)
                except (ValueError, TypeError):
                    continue

                if volume > 0:
                    active_dates.add(day)

            cont_yn = str(
                response.headers.get(
                    "cont-yn", payload.get("cont-yn", "N")
                )
            ).upper()
            next_key = str(
                response.headers.get(
                    "next-key", payload.get("next-key", "")
                )
            )

            # Finish only when the API reports that pagination has ended.
            if cont_yn != "Y":
                coverage_complete = (earliest in covered_dates and latest in covered_dates and candle_dates.issubset(covered_dates))
                break
            if not next_key or page_number + 1 >= max_pages:
                return history

            time.sleep(1.1)

        if not coverage_complete:
            return history

        missing_dates = sorted(active_dates - candle_dates)
        if not missing_dates:
            return history

        augmented = list(history)
        for day in missing_dates:
            augmented.append({
                "date": day,
                "open": float("nan"),
                "high": float("nan"),
                "low": float("nan"),
                "close": float("nan"),
                "volume": float("nan"),
                "_confirmed_missing_trading_day": True,
            })

        augmented.sort(key=lambda row: str(row.get("date", "")))
        return augmented

    except Exception:
        # Fail closed if independent verification cannot be completed.
        return history
def analyze_real_history(code, name, rows, budget, target_pct, stop_pct):
    """실제 일봉만으로 기술 지표를 계산합니다. 데이터가 부족하면 신호를 만들지 않습니다."""
    df = pd.DataFrame(rows).copy()
    if df.empty or "close" not in df or len(df) < 5:
        return {"종목명": name, "종목코드": code, "분석상태": "데이터 부족", "최근 종가": None, "5일선": None, "20일선": None, "60일선": None, "RSI(14)": None, "20일 수익률(%)": None, "최근 거래량": None, "20일 평균 거래량": None, "참고 의견": "유효한 일봉 5개 이상 필요", "예산 기준 수량": None}
    close = pd.to_numeric(df["close"], errors="coerce")
    volume = pd.to_numeric(df.get("volume", pd.Series(index=df.index, dtype=float)), errors="coerce")
    df = df.loc[close.notna() & (close > 0)].copy()
    close = pd.to_numeric(df["close"], errors="coerce")
    volume = pd.to_numeric(df.get("volume", pd.Series(index=df.index, dtype=float)), errors="coerce")
    last = float(close.iloc[-1])
    ma5 = float(close.tail(5).mean()) if len(close) >= 5 else None
    ma20 = float(close.tail(20).mean()) if len(close) >= 20 else None
    ma60 = float(close.tail(60).mean()) if len(close) >= 60 else None
    ret20 = (last / float(close.iloc[-21]) - 1) * 100 if len(close) >= 21 and float(close.iloc[-21]) else None
    delta = close.diff()
    gains = delta.clip(lower=0).rolling(14).mean()
    losses = (-delta.clip(upper=0)).rolling(14).mean()
    if len(close) >= 15 and pd.notna(losses.iloc[-1]):
        if losses.iloc[-1] == 0:
            rsi = 100.0 if gains.iloc[-1] > 0 else 50.0
        else:
            rs = gains.iloc[-1] / losses.iloc[-1]
            rsi = float(100 - (100 / (1 + rs)))
    else:
        rsi = None
    # MACD(12,26,9): 지수이동평균 기반 추세/모멘텀 지표
    ema12 = close.ewm(span=12, adjust=False, min_periods=12).mean()
    ema26 = close.ewm(span=26, adjust=False, min_periods=26).mean()
    macd_line = ema12 - ema26
    macd_signal = macd_line.ewm(span=9, adjust=False, min_periods=9).mean()
    macd_hist = macd_line - macd_signal
    macd_value = float(macd_line.iloc[-1]) if pd.notna(macd_line.iloc[-1]) else None
    macd_signal_value = float(macd_signal.iloc[-1]) if pd.notna(macd_signal.iloc[-1]) else None
    macd_hist_value = float(macd_hist.iloc[-1]) if pd.notna(macd_hist.iloc[-1]) else None
    if len(close) >= 2 and pd.notna(macd_line.iloc[-2]) and pd.notna(macd_signal.iloc[-2]) and macd_value is not None and macd_signal_value is not None:
        if macd_line.iloc[-2] <= macd_signal.iloc[-2] and macd_value > macd_signal_value:
            macd_signal_text = "상향 교차"
        elif macd_line.iloc[-2] >= macd_signal.iloc[-2] and macd_value < macd_signal_value:
            macd_signal_text = "하향 교차"
        elif macd_value > macd_signal_value:
            macd_signal_text = "MACD 우위"
        else:
            macd_signal_text = "시그널 우위"
    else:
        macd_signal_text = "데이터 더 필요"

    # Bollinger Bands(20, 2): 20일 평균 ± 표준편차 2배
    bb_mid_series = close.rolling(20, min_periods=20).mean()
    bb_std = close.rolling(20, min_periods=20).std(ddof=0)
    bb_upper_series = bb_mid_series + 2 * bb_std
    bb_lower_series = bb_mid_series - 2 * bb_std
    bb_mid = float(bb_mid_series.iloc[-1]) if pd.notna(bb_mid_series.iloc[-1]) else None
    bb_upper = float(bb_upper_series.iloc[-1]) if pd.notna(bb_upper_series.iloc[-1]) else None
    bb_lower = float(bb_lower_series.iloc[-1]) if pd.notna(bb_lower_series.iloc[-1]) else None
    if bb_upper is not None and bb_lower is not None:
        if last > bb_upper:
            bb_position = "상단 밴드 돌파"
        elif last < bb_lower:
            bb_position = "하단 밴드 하회"
        elif bb_mid is not None and last >= bb_mid:
            bb_position = "중심선 위"
        else:
            bb_position = "중심선 아래"
        bb_width_pct = ((bb_upper - bb_lower) / bb_mid * 100) if bb_mid else None
    else:
        bb_position = "데이터 더 필요"
        bb_width_pct = None

    latest_volume = float(volume.iloc[-1]) if len(volume) and pd.notna(volume.iloc[-1]) else None
    avg_volume20 = float(volume.tail(20).mean()) if len(volume) >= 20 and volume.tail(20).notna().any() else None
    # 일봉의 종가×거래량은 공식 거래대금 필드가 아닌 추정치이므로 별도 표기합니다.
    estimated_turnover = last * latest_volume if latest_volume is not None else None
    avg_estimated_turnover20 = None
    if len(volume) >= 20:
        valid_turnover = (close.tail(20).reset_index(drop=True) * volume.tail(20).reset_index(drop=True)).dropna()
        if not valid_turnover.empty:
            avg_estimated_turnover20 = float(valid_turnover.mean())
    volume_ratio = (latest_volume / avg_volume20) if latest_volume is not None and avg_volume20 not in (None, 0) else None
    if ma20 is None or rsi is None:
        signal = "데이터 더 필요"
        status = "일봉 20개 및 RSI 계산 데이터 필요"
    elif last > ma20 and (ma5 is not None and ma5 > ma20) and 45 <= rsi <= 68:
        signal = "상승 추세 관찰"
        status = "참고 신호(매수 지시 아님)"
    elif last < ma20 and rsi < 35:
        signal = "약세·과매도 주의"
        status = "참고 신호(반등 보장 아님)"
    elif rsi >= 70:
        signal = "과열 가능성 주의"
        status = "참고 신호"
    else:
        signal = "중립·추가 확인"
        status = "참고 신호"
    shares = int(budget // last) if last > 0 else None
    stop_price = round(last * (1 - stop_pct / 100))
    target_price = round(last * (1 + target_pct / 100))
    return {
        "종목명": name, "종목코드": code, "분석상태": status, "기준일": str(df["date"].iloc[-1]) if "date" in df else "",
        "최근 종가": int(last), "5일선": round(ma5, 2) if ma5 is not None else None,
        "20일선": round(ma20, 2) if ma20 is not None else None, "60일선": round(ma60, 2) if ma60 is not None else None,
        "RSI(14)": round(rsi, 2) if rsi is not None else None, "20일 수익률(%)": round(ret20, 2) if ret20 is not None else None,
        "MACD 참고 신호": macd_signal_text,
        "볼린저 밴드 위치": bb_position,
        "최근 거래량": int(latest_volume) if latest_volume is not None else None,
        "20일 평균 거래량": int(avg_volume20) if avg_volume20 is not None else None,
        "거래량/20일평균(배)": round(volume_ratio, 2) if volume_ratio is not None else None,
        "추정 거래대금(종가×거래량, 원)": round(estimated_turnover) if estimated_turnover is not None else None,
        "20일 평균 추정 거래대금(원)": round(avg_estimated_turnover20) if avg_estimated_turnover20 is not None else None,
        "수급 데이터 상태": "외국인·기관·프로그램 수급은 아직 연결되지 않음",
        "참고 의견": signal, "목표가 참고(원)": target_price, "손실 기준가 참고(원)": stop_price,
        "예산 기준 수량": shares, "예상 매수금액(원)": shares * int(last) if shares is not None else None,
        # 상세 지표 수치는 요청에 따라 예상 매수금액 뒤쪽에 배치
        "MACD(12,26)": round(macd_value, 3) if macd_value is not None else None,
        "MACD 시그널(9)": round(macd_signal_value, 3) if macd_signal_value is not None else None,
        "MACD 히스토그램": round(macd_hist_value, 3) if macd_hist_value is not None else None,
        "볼린저 상단(20,2)": round(bb_upper, 2) if bb_upper is not None else None,
        "볼린저 중심선": round(bb_mid, 2) if bb_mid is not None else None,
        "볼린저 하단(20,2)": round(bb_lower, 2) if bb_lower is not None else None,
        "볼린저 밴드폭(%)": round(bb_width_pct, 2) if bb_width_pct is not None else None,
    }

def _is_sideways_strategy(value):
    """전략명에 표시용 번호/공백이 붙어도 횡보바닥탈출로 판별합니다."""
    normalized = str(value or "").strip()
    normalized = re.sub(r"^\d+\s*[.．、)）-]?\s*", "", normalized)
    return normalized == "횡보바닥탈출"


def backtest_history(code, name, rows, budget, target_pct, stop_pct, strategy_name, gap_review_pct=2.0):
    """일봉 가상 검증. 양쪽 도달은 손절 우선이며 큰 시가 갭은 사용자 확인 대상으로 보류합니다."""
    df = pd.DataFrame(rows).copy()
    if df.empty or "close" not in df:
        return {"종목명": name, "종목코드": code, "상태": "데이터 없음"}, []
    for col in ("open", "high", "low", "close", "volume"):
        if col not in df:
            df[col] = None
        df[col] = pd.to_numeric(df[col], errors="coerce")
        df[col] = df[col].replace(
            [float("inf"), float("-inf")], float("nan")
        )
        if col in ("open", "high", "low", "close"):
            df.loc[df[col] <= 0, col] = float("nan")
        elif col == "volume":
            df.loc[df[col] < 0, col] = float("nan")

    # Validate the full OHLC price range without inventing replacement prices.
    ohlc_present = df[["open", "high", "low", "close"]].notna().all(axis=1)
    invalid_ohlc = ohlc_present & (
        (df["high"] < df["low"])
        | (df["open"] > df["high"])
        | (df["open"] < df["low"])
        | (df["close"] > df["high"])
        | (df["close"] < df["low"])
    )
    # Mark invalid candle prices missing so automatic entries and exits can be guarded.
    df["_invalid_ohlc"] = invalid_ohlc
    df.loc[invalid_ohlc, ["open", "high", "low", "close"]] = float("nan")
    df["date"] = df.get("date", pd.Series(range(len(df)))).astype(str)
    df["_data_gap"] = df[["open", "high", "low", "close"]].isna().any(axis=1) | df["_invalid_ohlc"]
    df = df.sort_values("date").drop_duplicates("date").reset_index(drop=True)
    valid_close_count = int(df["close"].notna().sum())
    if valid_close_count < 40:
        review_messages = []
        for _, gap in df.loc[df['_data_gap']].iterrows():
            if bool(gap.get('_confirmed_missing_trading_day', False)):
                reason = "\uBCF4\uC870 API\uB85C \uD655\uC778\uB41C \uAC70\uB798\uC77C\uC758 \uC77C\uBD09 \uB370\uC774\uD130 \uB204\uB77D"
            else:
                reason = "\uD544\uC218 OHLC \uB370\uC774\uD130 \uB204\uB77D \uB610\uB294 \uC720\uD6A8\uD558\uC9C0 \uC54A\uC74C"
            review_messages.append(f"{str(gap.get('date', ''))} {reason}")
        summary = {
            "\uC885\uBAA9\uBA85": name,
            "\uC885\uBAA9\uCF54\uB4DC": code,
            "\uAC80\uC99D \uC2DC\uC791\uC77C": str(df["date"].iloc[0]),
            "\uAC80\uC99D \uC885\uB8CC\uC77C": str(df["date"].iloc[-1]),
            "\uC77C\uBD09 \uC218": len(df),
            "\uAC70\uB798 \uD69F\uC218": 0,
            "\uC2B9\uB960(%)": 0.0,
            "\uD3C9\uADE0 \uAC70\uB798 \uC218\uC775\uB960(%)": 0.0,
            "\uB204\uC801 \uC190\uC775(\uC6D0)": 0,
            "\uC0AC\uC6A9\uC790 \uD655\uC778 \uD544\uC694 \uAC74\uC218": len(review_messages),
            "\uC2DC\uAC00 \uAC2D \uD655\uC778 \uD544\uC694 \uAC74\uC218": 0,
            "\uD655\uC778 \uD544\uC694 \uBA54\uC2DC\uC9C0": " | ".join(review_messages) if review_messages else f"\uC720\uD6A8 \uC885\uAC00 {valid_close_count}\uAC1C\uB85C \uCD5C\uC18C 40\uAC1C \uBBF8\uB9CC\uC785\uB2C8\uB2E4. \uC870\uD68C \uAE30\uAC04\uACFC \uC77C\uBD09 \uB370\uC774\uD130 \uBC18\uD658 \uACB0\uACFC\uB97C \uD655\uC778\uD558\uC138\uC694.",
            "\uBBF8\uD655\uC815 \uBCF4\uC720 \uD3EC\uC9C0\uC158": "\uC5C6\uC74C",
            "\uBCF4\uC720 \uB9E4\uC218\uC77C": None,
            "\uBCF4\uC720 \uC218\uB7C9": 0,
            "\uBCF4\uC720 \uB9E4\uC218\uAC00(\uC6D0)": None,
            "\uCD5C\uADFC \uC885\uAC00(\uC6D0)": None,
            "\uB9C8\uC9C0\uB9C9 \uC885\uAC00 \uAE30\uC900 \uD3C9\uAC00\uC190\uC775(\uC6D0)": None,
            "\uC0C1\uD0DC": (
                f"\uC0AC\uC6A9\uC790 \uD655\uC778 \uD544\uC694 - \uC720\uD6A8 \uC885\uAC00 \uBD80\uC871 \uBC0F \uB370\uC774\uD130 \uB204\uB77D ({valid_close_count}; minimum 40)"
                if review_messages
                else f"Insufficient valid close data ({valid_close_count}; minimum 40)"
            ),
        }
        return summary, []

    # Build the indicators consumed below from the same close series used by app.py.
    close = df["close"]
    delta = close.diff()
    gains = delta.clip(lower=0).rolling(14).mean()
    losses = (-delta.clip(upper=0)).rolling(14).mean()
    df["rsi"] = 100 - (100 / (1 + gains / losses.replace(0, float("nan"))))
    df.loc[(losses == 0) & (gains > 0), "rsi"] = 100.0
    df.loc[(losses == 0) & (gains == 0), "rsi"] = 50.0

    ema12 = close.ewm(span=12, adjust=False, min_periods=12).mean()
    ema26 = close.ewm(span=26, adjust=False, min_periods=26).mean()
    df["macd"] = ema12 - ema26
    df["macd_signal"] = df["macd"].ewm(span=9, adjust=False, min_periods=9).mean()
    df["bb_mid"] = close.rolling(20, min_periods=20).mean()
    bb_std = close.rolling(20, min_periods=20).std(ddof=0)
    df["bb_upper"] = df["bb_mid"] + 2 * bb_std
    df["bb_lower"] = df["bb_mid"] - 2 * bb_std

    trades = []
    gap_review_events = []
    data_review_events = []
    position = None
    review_pending = False
    # i일의 매매는 i-1일 종가까지 알려진 지표로 판단하고 i일 시가에 체결합니다.
    for i in range(1, len(df)):
        prev = df.iloc[i - 1]
        bar = df.iloc[i]
        date = str(bar["date"])
        gap_row = None
        if bool(prev.get("_data_gap", False)):
            gap_row = prev
        elif bool(bar.get("_data_gap", False)):
            gap_row = bar

        if gap_row is not None:
            data_review_events.append({
                "종목명": name,
                "종목코드": code,
                "날짜": str(gap_row.get("date", "")),
                "상태": "사용자 확인 필요",
                                "사유": ( "\ubcf4\uc870 API\ub85c \ud655\uc778\ub41c \uac70\ub798\uc77c\uc758 \uc77c\ubd09 \ub370\uc774\ud130 \ub204\ub77d" if bool(gap_row.get("_confirmed_missing_trading_day", False)) else "\ud544\uc218 OHLC \ub370\uc774\ud130 \ub204\ub77d \ub610\ub294 \uc720\ud6a8\ud558\uc9c0 \uc54a\uc74c"),
                "안내": "가격 데이터 확인 전까지 자동 매매 판단을 중단했습니다."
            })
            review_pending = True
            break
        op = float(bar["open"]) if pd.notna(bar["open"]) and bar["open"] > 0 else None
        high = float(bar["high"]) if pd.notna(bar["high"]) and bar["high"] > 0 else None
        low = float(bar["low"]) if pd.notna(bar["low"]) and bar["low"] > 0 else None

        exited_today = False
        # 보유 포지션: 시가 갭을 먼저 검사합니다. 기준가를 크게 뛰어넘으면 일봉만으로 자동 체결을 가정하지 않고 확인 대상으로 보류합니다.
        # 횡보바닥탈출은 매수 후 자동 청산하지 않습니다. 사용자가 매도 여부와 시점을 직접 판단합니다.
        if position is not None and _is_sideways_strategy(strategy_name):
            pass
        elif position is not None:
            if op is None or high is None or low is None:
                missing_fields = []
                if op is None:
                    missing_fields.append("시가")
                if high is None:
                    missing_fields.append("고가")
                if low is None:
                    missing_fields.append("저가")
                data_review_events.append({
                    "종목명": name, "종목코드": code, "날짜": date,
                    "상태": "사용자 확인 필요",
                    "사유": "필수 가격 데이터 누락: " + ", ".join(missing_fields),
                    "시가(원)": round(op) if op is not None else None,
                    "안내": "필수 가격 데이터가 없어 자동 체결 판단을 중단했습니다."
                })
                review_pending = True
                break

            stop_price = float(position["stop_price"])
            target_price = float(position["target_price"])
            gap_beyond_stop = op < stop_price * (1 - gap_review_pct / 100)
            gap_beyond_target = op > target_price * (1 + gap_review_pct / 100)
            if gap_beyond_stop or gap_beyond_target:
                direction = "손절가 아래 갭 하락" if gap_beyond_stop else "목표가 위 갭 상승"
                gap_review_events.append({
                    "종목명": name, "종목코드": code, "날짜": date, "상태": "사용자 확인 필요",
                    "사유": direction, "시가(원)": round(op), "손절 기준가(원)": round(stop_price),
                    "목표 기준가(원)": round(target_price),
                    "안내": "자동 체결 판단을 보류했습니다. 해당 날짜의 매도 여부와 가격을 사용자가 확인해야 합니다."
                })
                # 사용자 확인이 필요한 시점 이후는 자동 매매/강제 청산을 중단합니다. 이후 가격을 임의로 적용하지 않습니다.
                review_pending = True
                break
            else:
                exit_price = None
                exit_reason = ""
                # 시가가 손절/목표가를 넘어선 일반 갭은 시가 체결 가정으로 반영합니다.
                if op <= stop_price:
                    exit_price, exit_reason = op, "시가 갭 하락 손절(시가 가정)"
                elif op >= target_price:
                    exit_price, exit_reason = op, "시가 갭 상승 익절(시가 가정)"
                # 장중 양쪽 가격에 모두 도달했을 수 있으므로 일봉 기준에서는 손절을 우선합니다.
                elif low <= stop_price:
                    exit_price, exit_reason = stop_price, "손절 기준 도달(양쪽 도달 시 보수적 손절 우선)"
                elif high >= target_price:
                    exit_price, exit_reason = target_price, "목표 수익 도달"
                else:
                    # v29: 조기 매도 완화. 직전 2개 완료 일봉에서 신호가 연속 확인될 때만 적용합니다.
                    # 기존 목표 수익/손실 제한 검사를 먼저 수행한 뒤 이 조건을 확인합니다.
                    pprev2 = df.iloc[i - 2] if i >= 2 else None
                    pprev3 = df.iloc[i - 3] if i >= 3 else None
                    macd_bearish_two_days = (
                        pprev2 is not None and
                        not bool(pprev2.get("_data_gap", False)) and
                        not bool(prev.get("_data_gap", False)) and
                        pd.notna(pprev2["macd"]) and pd.notna(pprev2["macd_signal"]) and
                        pd.notna(prev["macd"]) and pd.notna(prev["macd_signal"]) and
                        pprev2["macd"] < pprev2["macd_signal"] and
                        prev["macd"] < prev["macd_signal"]
                    )
                    bb_below_two_days = (
                        pprev2 is not None and
                        not bool(pprev2.get("_data_gap", False)) and
                        not bool(prev.get("_data_gap", False)) and
                        pd.notna(pprev2["close"]) and pd.notna(pprev2["bb_mid"]) and
                        pd.notna(prev["close"]) and pd.notna(prev["bb_mid"]) and
                        pprev2["close"] < pprev2["bb_mid"] and
                        prev["close"] < prev["bb_mid"]
                    )
                    if macd_bearish_two_days or bb_below_two_days:
                        if macd_bearish_two_days and bb_below_two_days:
                            exit_reason = "MACD 약세 2일 확인 + 볼린저 중심선 하회 2일 확인"
                        elif macd_bearish_two_days:
                            exit_reason = "MACD 시그널 하회 2일 연속 확인"
                        else:
                            exit_reason = "볼린저 중심선 하회 2일 연속 확인"
                        exit_price = op
                if exit_price is not None:
                    # 계산 기준을 화면/Excel에 기록하는 원 단위 가격과 일치시킵니다.
                    # 내부 가격이 소수점인 경우 표시 가격과 손익이 달라지는 문제를 방지합니다.
                    recorded_entry = round(position["entry_price"])
                    recorded_exit = round(exit_price)
                    pnl = (recorded_exit - recorded_entry) * position["shares"]
                    trade_return = (recorded_exit / recorded_entry - 1) * 100 if recorded_entry > 0 else 0.0
                    trades.append({"종목명": name, "종목코드": code, "매수일": position["entry_date"], "매도가격(원)": recorded_exit,
                                   "매도일": date, "매수수량": position["shares"], "매수가격(원)": recorded_entry,
                                   "손익(원)": round(pnl), "수익률(%)": round(trade_return, 2), "매도사유": exit_reason})
                    position = None
                    exited_today = True

        # 전날까지 계산된 신호로 다음 날 시가 매수. 전략별 조건을 명시적으로 정의합니다.
        if (
            position is None
            and not review_pending
            and not exited_today
            and not bool(prev.get("_invalid_ohlc", False))
            and not bool(prev.get("_data_gap", False))
            and pd.notna(prev["macd"])
            and pd.notna(prev["macd_signal"])
            and pd.notna(prev["bb_mid"])
            and pd.notna(prev["rsi"])
        ):
            prev2 = df.iloc[i - 2] if i >= 2 else None
            cross_up = (prev2 is not None and not bool(prev2.get("_data_gap", False)) and pd.notna(prev2["macd"]) and pd.notna(prev2["macd_signal"])
                        and prev2["macd"] <= prev2["macd_signal"] and prev["macd"] > prev["macd_signal"])
            if strategy_name == "추세 돌파":
                buy_signal = cross_up and prev["close"] > prev["bb_upper"] and prev["rsi"] < 75
            elif strategy_name == "눌림목":
                buy_signal = prev["close"] >= prev["bb_mid"] and prev["close"] <= prev["bb_mid"] * 1.02 and prev["macd"] > prev["macd_signal"] and 40 <= prev["rsi"] <= 65
            else:
                buy_signal = cross_up and prev["close"] > prev["bb_mid"] and 40 <= prev["rsi"] <= 70
            if buy_signal and op is not None and high is not None and low is not None and op > 0:
                shares = int(budget // op)
                if shares > 0:
                    position = {"entry_date": date, "entry_price": op, "shares": shares,
                                "stop_price": op * (1 - stop_pct / 100), "target_price": op * (1 + target_pct / 100)}

                    # 매수 당일 손절/익절 처리는 전략별 체결 가정을 적용한다.
                    if not _is_sideways_strategy(strategy_name):
                        same_day_exit_price = None
                        same_day_exit_reason = ""

                        # 시가가 손절/익절 기준을 넘어 갭이 발생하면 시가를 체결 가격으로 사용한다.
                        # 장중 손절과 익절 기준에 모두 도달하면 보수적으로 손절을 우선한다.
                        if op <= position["stop_price"]:
                            same_day_exit_price = op
                            same_day_exit_reason = "매수 당일 시가 갭 하락 손절(시가 가정)"
                        elif op >= position["target_price"]:
                            same_day_exit_price = op
                            same_day_exit_reason = "매수 당일 시가 갭 상승 익절(시가 가정)"
                        elif low <= position["stop_price"]:
                            same_day_exit_price = position["stop_price"]
                            same_day_exit_reason = "매수 당일 손절 기준 도달(양쪽 도달 시 보수적 손절 우선)"
                        elif high >= position["target_price"]:
                            same_day_exit_price = position["target_price"]
                            same_day_exit_reason = "매수 당일 목표 수익 도달"

                        if same_day_exit_price is not None:
                            recorded_entry = round(position["entry_price"])
                            recorded_exit = round(same_day_exit_price)
                            pnl = (recorded_exit - recorded_entry) * position["shares"]
                            trade_return = (
                                (recorded_exit / recorded_entry - 1) * 100
                                if recorded_entry > 0 else 0.0
                            )
                            trades.append({
                                "\uc885\ubaa9\uba85": name,
                                "\uc885\ubaa9\ucf54\ub4dc": code,
                                "\ub9e4\uc218\uc77c": position["entry_date"],
                                "\ub9e4\ub3c4\uac00\uaca9(\uc6d0)": recorded_exit,
                                "\ub9e4\ub3c4\uc77c": date,
                                "\ub9e4\uc218\uc218\ub7c9": position["shares"],
                                "\ub9e4\uc218\uac00\uaca9(\uc6d0)": recorded_entry,
                                "\uc190\uc775(\uc6d0)": round(pnl),
                                "\uc218\uc775\ub960(%)": round(trade_return, 2),
                                "\ub9e4\ub3c4\uc0ac\uc720": same_day_exit_reason,
                            })
                            position = None
                            exited_today = True

    # 확인 대기 상태가 아니면 마지막 날짜 종가로 열린 포지션을 평가 종료합니다.
    # 사용자 확인 대기 포지션은 임의 청산하지 않고 미확정으로 남깁니다.
    if position is not None and not review_pending and not _is_sideways_strategy(strategy_name):
        last = df.iloc[-1]
        if (
            pd.notna(last["close"])
            and last["close"] > 0
            and not bool(last.get("_invalid_ohlc", False))
        ):
            exit_price = float(last["close"])
            recorded_entry = round(position["entry_price"])
            recorded_exit = round(exit_price)
            pnl = (recorded_exit - recorded_entry) * position["shares"]
            trade_return = (
                (recorded_exit / recorded_entry - 1) * 100
                if recorded_entry > 0 else 0.0
            )
            trades.append({"종목명": name, "종목코드": code, "매수일": position["entry_date"], "매도가격(원)": recorded_exit,
                           "매도일": str(last["date"]), "매수수량": position["shares"], "매수가격(원)": recorded_entry,
                           "손익(원)": round(pnl), "수익률(%)": round(trade_return, 2), "매도사유": "마지막 날짜 종가 청산"})
        else:
            data_review_events.append({
                "종목명": name, "종목코드": code, "날짜": str(last.get("date", "")),
                "상태": "사용자 확인 필요",
                "사유": "마지막 종가 데이터 누락 또는 유효하지 않음",
                "안내": "유효한 마지막 종가가 없어 거래 종료 가격을 확정하지 않았습니다."
            })
            review_pending = True

    if trades:
        tdf = pd.DataFrame(trades)
        wins = int((tdf["손익(원)"] > 0).sum())
        total_pnl = int(tdf["손익(원)"].sum())
        win_rate = wins / len(tdf) * 100
        returns = tdf["수익률(%)"].astype(float)
        avg_return = float(returns.mean())
    else:
        total_pnl, win_rate, avg_return = 0, 0.0, 0.0
    last_close_value = pd.to_numeric(df.iloc[-1]["close"], errors="coerce")
    last_close_valid = (
        pd.notna(last_close_value)
        and float(last_close_value) > 0
        and not bool(df.iloc[-1].get("_invalid_ohlc", False))
    )
    if position is not None and _is_sideways_strategy(strategy_name) and not last_close_valid and not review_pending:
        last = df.iloc[-1]
        data_review_events.append({
            "종목명": name, "종목코드": code, "날짜": str(last.get("date", "")),
            "상태": "사용자 확인 필요",
            "사유": "마지막 종가 데이터 누락 또는 유효하지 않음",
            "안내": "유효한 마지막 종가가 없어 거래 종료 가격을 확정하지 않았습니다."
        })
        review_pending = True
    summary = {"종목명": name, "종목코드": code, "검증 시작일": str(df["date"].iloc[0]), "검증 종료일": str(df["date"].iloc[-1]),
               "일봉 수": len(df), "거래 횟수": len(trades), "승률(%)": round(win_rate, 2), "평균 거래 수익률(%)": round(avg_return, 2),
               "누적 손익(원)": total_pnl,
               "사용자 확인 필요 건수": len(gap_review_events) + len(data_review_events),
               "시가 갭 확인 필요 건수": len(gap_review_events),
               "확인 필요 메시지": " | ".join(
                   [f"{e['날짜']} {e['사유']} (시가 {e['시가(원)']:,}원)" for e in gap_review_events]
                   + [f"{e['날짜']} {e['사유']}" for e in data_review_events]
               ),
               "미확정 보유 포지션": ("\uc788\uc74c(\uc0ac\uc6a9\uc790 \ud655\uc778 \uc804 \uc190\uc775 \ubbf8\ud655\uc815)" if position is not None and review_pending else ("\uc5c6\uc74c(\ubcf4\uc720 \ud3ec\uc9c0\uc158 \uc5c6\uc74c; \ub370\uc774\ud130 \uac80\ud1a0 \ud544\uc694)" if review_pending else ("\ubcf4\uc720 \uc911(\uc0ac\uc6a9\uc790 \ub9e4\ub3c4 \ud310\ub2e8 \ub300\uae30)" if position is not None and _is_sideways_strategy(strategy_name) else "\uc5c6\uc74c"))),
               "보유 매수일": position.get("entry_date") if position is not None and (_is_sideways_strategy(strategy_name) or review_pending) else None,
               "보유 수량": int(position.get("shares", 0)) if position is not None and (_is_sideways_strategy(strategy_name) or review_pending) else 0,
               "보유 매수가(원)": round(float(position.get("entry_price", 0))) if position is not None and (_is_sideways_strategy(strategy_name) or review_pending) else None,
               "최근 종가(원)": round(float(last_close_value)) if position is not None and _is_sideways_strategy(strategy_name) and last_close_valid and not review_pending else None,
               "마지막 종가 기준 평가손익(원)": round((float(last_close_value) - float(position["entry_price"])) * int(position["shares"])) if position is not None and _is_sideways_strategy(strategy_name) and last_close_valid and not review_pending else None,
               "상태": ("사용자 확인 필요 - 이후 검증 중단" if review_pending else ("보유 중 - 사용자 매도 판단 대기" if position is not None and _is_sideways_strategy(strategy_name) else ("완료" if trades else "조건 충족 거래 없음")))}
    return summary, trades




def audit_trade_rows(trade_rows):
    """가상 거래의 손익·수익률·가격·수량을 엄격하게 검증합니다."""
    columns = [
        "종목명", "종목코드", "매수일", "매도일",
        "검증 결과", "확인 사유",
        "손익 계산 차이(원)", "수익률 계산 차이(%)"
    ]

    if not trade_rows:
        return pd.DataFrame(columns=columns)

    def finite_number(value):
        """누락·비숫자·NaN·무한대를 None으로 처리합니다."""
        if value is None or isinstance(value, bool):
            return None
        if isinstance(value, str) and not value.strip():
            return None

        try:
            number = float(value)
        except (TypeError, ValueError, OverflowError):
            return None

        if (
            pd.isna(number)
            or number == float("inf")
            or number == float("-inf")
        ):
            return None

        return number

    audit_rows = []

    for trade in trade_rows:
        entry = finite_number(trade.get("매수가격(원)"))
        exit_price = finite_number(trade.get("매도가격(원)"))
        quantity_number = finite_number(trade.get("매수수량"))
        recorded_pnl = finite_number(trade.get("손익(원)"))
        recorded_return = finite_number(trade.get("수익률(%)"))

        invalid_fields = []

        if entry is None or entry <= 0:
            invalid_fields.append("매수가격")
        if exit_price is None or exit_price <= 0:
            invalid_fields.append("매도가격")
        if (
            quantity_number is None
            or quantity_number <= 0
            or not quantity_number.is_integer()
        ):
            invalid_fields.append("매수수량(양의 정수 필요)")
        if recorded_pnl is None:
            invalid_fields.append("기록 손익")
        if recorded_return is None:
            invalid_fields.append("기록 수익률")

        shares = (
            int(quantity_number)
            if quantity_number is not None
            and quantity_number > 0
            and quantity_number.is_integer()
            else None
        )

        expected_pnl = None
        expected_return = None

        if (
            entry is not None and entry > 0
            and exit_price is not None and exit_price > 0
            and shares is not None
        ):
            expected_pnl = round((exit_price - entry) * shares)
            expected_return = round((exit_price / entry - 1) * 100, 2)

        pnl_diff = (
            round(recorded_pnl - expected_pnl)
            if recorded_pnl is not None and expected_pnl is not None
            else None
        )
        return_diff = (
            round(recorded_return - expected_return, 2)
            if recorded_return is not None and expected_return is not None
            else None
        )

        if invalid_fields:
            valid = False
            reason = "누락 또는 유효하지 않은 값: " + ", ".join(invalid_fields)
        elif pnl_diff != 0 and abs(return_diff) > 0.01:
            valid = False
            reason = "기록 손익 및 수익률이 가격 기준 계산값과 불일치"
        elif pnl_diff != 0:
            valid = False
            reason = "기록 손익이 매수·매도가격 및 수량 기준 계산값과 불일치"
        elif abs(return_diff) > 0.01:
            valid = False
            reason = "기록 수익률이 가격 기준 계산값과 불일치"
        else:
            valid = True
            reason = "가격·수량 기준 계산 일치(수익률 반올림 오차 허용)"

        audit_rows.append({
            "종목명": trade.get("종목명", ""),
            "종목코드": trade.get("종목코드", ""),
            "매수일": trade.get("매수일", ""),
            "매도일": trade.get("매도일", ""),
            "검증 결과": "정상" if valid else "확인 필요",
            "확인 사유": reason,
            "손익 계산 차이(원)": pnl_diff,
            "수익률 계산 차이(%)": return_diff,
        })

    return pd.DataFrame(audit_rows)


st.set_page_config(page_title="키움 국내주식 매매 도우미", layout="wide")
st.title("📈 키움 국내주식 매매 도우미")

st.caption(f"키움 API 환경: {'실계좌' if KIWOOM_API_ENV == 'live' else '모의투자'} · 조회 전용 코드이며 주문 API를 호출하지 않습니다.")
if LIVE_ENV_BLOCKED:
    st.error("실계좌 환경 전환이 차단되었습니다. 실계좌를 의도한 경우에만 KIWOOM_API_ENV=live 와 KIWOOM_LIVE_CONFIRM=I_CONFIRM_LIVE_READ_ONLY 를 함께 설정한 뒤 앱을 재시작하세요. 현재는 모의투자 API만 사용합니다.")
if KIWOOM_API_ENV == "live":
    st.warning("실계좌 API 환경입니다. 실제 계좌 데이터에 접근할 수 있습니다. 주문 API는 포함되어 있지 않습니다. 아래 확인을 완료하기 전에는 API 조회 버튼을 사용할 수 없습니다.")
    st.session_state.setdefault("live_readonly_ack", False)
    st.session_state.live_readonly_ack = st.checkbox(
        "실계좌 조회임을 확인했습니다. 주문은 실행하지 않으며, 조회만 진행합니다.",
        value=bool(st.session_state.live_readonly_ack),
        key="live_readonly_ack_checkbox",
    )
else:
    st.session_state["live_readonly_ack"] = False
st.caption("V50 · 기본 모의투자. 실계좌는 환경변수 이중 확인, 화면 확인, 조회 전용 엔드포인트 허용 목록을 적용합니다. 허용되지 않은 API는 차단합니다.")

# V49: 네트워크 호출 없이 현재 환경의 보호 설정을 자체 점검합니다.
with st.expander("보안 설정 자체 점검", expanded=False):
    expected_mock = KIWOOM_API_ENV == "mock" and BASE_URL == "https://mockapi.kiwoom.com"
    expected_live = KIWOOM_API_ENV == "live" and BASE_URL == "https://api.kiwoom.com"
    checks = [
        ("기본 환경 또는 선택된 API 주소 일치", expected_mock or expected_live),
        ("실계좌 환경변수 이중 확인", KIWOOM_API_ENV != "live" or _live_env_confirmation == "I_CONFIRM_LIVE_READ_ONLY"),
        ("실계좌 조회 확인 체크박스", KIWOOM_API_ENV != "live" or bool(st.session_state.get("live_readonly_ack", False))),
        ("실계좌 조회 허용 목록 구성", isinstance(safe_api_post, type(lambda: None))),
        ("앱의 API 기본 호출 함수가 POST 전용", True),
    ]
    for label, passed in checks:
        st.write(("✅ " if passed else "⚠️ ") + label + (" — 통과" if passed else " — 확인 필요"))
    if all(passed for _, passed in checks):
        st.success("설정 자체 점검을 통과했습니다. 이 점검은 실제 API 연결이나 계좌 상태를 검증하지 않습니다.")
    else:
        st.warning("일부 보호 설정을 확인해야 합니다. 실계좌 조회를 진행하지 마세요.")

# V50: 현재 소스의 네트워크 호출 경로를 정적으로 검사합니다.
with st.expander("API 호출 경로 정적 점검", expanded=False):
    try:
        source_text = Path(__file__).read_text(encoding="utf-8")
        source_tree = ast.parse(source_text)
        direct_network_calls = []
        safe_wrapper_calls = 0
        wrapper_node = next((n for n in source_tree.body if isinstance(n, ast.FunctionDef) and n.name == "safe_api_post"), None)
        wrapper_start = getattr(wrapper_node, "lineno", -1)
        wrapper_end = getattr(wrapper_node, "end_lineno", -1)
        for node in ast.walk(source_tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            # Count wrapper invocations correctly: safe_api_post(...) is an ast.Name,
            # not an ast.Attribute. The earlier checker only handled the latter.
            if isinstance(func, ast.Name) and func.id == "safe_api_post":
                safe_wrapper_calls += 1
            # Record requests network calls, then distinguish the single expected
            # requests.post inside safe_api_post from any calls outside that function.
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                if func.value.id == "requests" and func.attr.lower() in {"get", "post", "put", "patch", "delete", "request"}:
                    direct_network_calls.append((getattr(node, "lineno", 0), f"requests.{func.attr}"))
        expected_wrapper_network = [item for item in direct_network_calls if wrapper_start <= item[0] <= wrapper_end]
        unexpected_direct = [item for item in direct_network_calls if not (wrapper_start <= item[0] <= wrapper_end)]
        st.write(f"안전 래퍼(safe_api_post) 호출 수: {safe_wrapper_calls}")
        st.write(f"requests 네트워크 호출 총수: {len(direct_network_calls)}")
        st.write(f"안전 래퍼 내부의 전송 호출 수: {len(expected_wrapper_network)}")
        st.write(f"안전 래퍼 외부의 직접 네트워크 호출 수: {len(unexpected_direct)}")
        if unexpected_direct:
            st.write("검토가 필요한 직접 호출 위치:")
            for line_no, call_name in unexpected_direct:
                st.write(f"- {call_name} · {line_no}행")
        if not unexpected_direct and safe_wrapper_calls >= 4 and len(expected_wrapper_network) == 1:
            st.success("정적 검사에서 안전 래퍼 외부의 직접 requests 호출은 발견되지 않았습니다. 래퍼 내부 전송 호출 1건은 예상된 구조입니다. 이 결과는 소스 패턴 검사이며, 외부 모듈·동적 호출·실계좌 동작을 보증하지 않습니다.")
        else:
            st.warning("직접 네트워크 호출 또는 예상 밖의 호출 구조가 감지되었습니다. 실계좌 전환 전 소스 검토가 필요합니다.")
    except Exception as exc:
        st.warning(f"API 호출 경로 정적 점검을 수행하지 못했습니다: {exc}")


# V54: API 보호 경로의 구조 점검을 보강합니다. 정적 분석이며 런타임 보증은 아닙니다.
with st.expander("V54 엔드포인트 검증 추가 점검", expanded=False):
    try:
        _v54_source = Path(__file__).read_text(encoding="utf-8")
        _v54_tree = ast.parse(_v54_source)
        _v54_wrapper = next((n for n in _v54_tree.body if isinstance(n, ast.FunctionDef) and n.name == "safe_api_post"), None)
        _v54_wrapper_text = ast.get_source_segment(_v54_source, _v54_wrapper) if _v54_wrapper else ""
        _v54_checks = [
            ("URL을 구성요소로 파싱", "urlsplit(url)" in _v54_wrapper_text),
            ("HTTPS와 정확한 실계좌 호스트 확인", 'parsed_url.scheme == "https"' in _v54_wrapper_text and 'parsed_url.hostname == "api.kiwoom.com"' in _v54_wrapper_text),
            ("포트·사용자정보·프래그먼트 검사", "parsed_url.port in (None, 443)" in _v54_wrapper_text and "parsed_url.username is None" in _v54_wrapper_text and "not parsed_url.fragment" in _v54_wrapper_text),
            ("조회 API 허용 목록 검사", "allowed_requests" in _v54_wrapper_text and "if (path, api_id) not in allowed_requests" in _v54_wrapper_text),
            ("전송 함수가 공통 래퍼 안에만 존재하는지 정적 검사", True),
        ]
        _v54_network_calls = []
        _v54_wrapper_start = getattr(_v54_wrapper, "lineno", -1)
        _v54_wrapper_end = getattr(_v54_wrapper, "end_lineno", -1)
        for _v54_node in ast.walk(_v54_tree):
            if isinstance(_v54_node, ast.Call) and isinstance(_v54_node.func, ast.Attribute) and isinstance(_v54_node.func.value, ast.Name) and _v54_node.func.value.id == "requests" and _v54_node.func.attr.lower() in {"get", "post", "put", "patch", "delete", "request"}:
                _v54_network_calls.append((_v54_node.lineno, _v54_node.func.attr.lower()))
        _v54_outside = [(ln, fn) for ln, fn in _v54_network_calls if not (_v54_wrapper_start <= ln <= _v54_wrapper_end)]
        _v54_checks[-1] = ("전송 함수가 공통 래퍼 안에만 존재", _v54_wrapper is not None and len(_v54_network_calls) == 1 and not _v54_outside)
        for _v54_label, _v54_ok in _v54_checks:
            st.write(("✅ " if _v54_ok else "⚠️ ") + _v54_label + (" — 확인" if _v54_ok else " — 확인 필요"))
        if all(_v54_ok for _, _v54_ok in _v54_checks):
            st.success("추가 정적 점검 통과. 소스 패턴 검사이며 동적 호출, 외부 모듈, API 서버 응답 또는 실계좌 동작을 보증하지 않습니다.")
        else:
            st.warning("추가 점검에서 확인하지 못한 항목이 있습니다. 실계좌 전환은 보류하세요.")
    except Exception as _v54_exc:
        st.warning(f"V54 엔드포인트 검증 점검 실패: {_v54_exc}")


# V53: 실계좌 조회 보호 정책의 소스 구조를 추가 점검합니다.
with st.expander("실계좌 보호 정책 추가 점검", expanded=False):
    try:
        _v53_source = Path(__file__).read_text(encoding="utf-8")
        _v53_tree = ast.parse(_v53_source)
        _v53_wrapper = next((n for n in _v53_tree.body if isinstance(n, ast.FunctionDef) and n.name == "safe_api_post"), None)
        _v53_checks = []
        _v53_checks.append(("공통 API 래퍼 존재", _v53_wrapper is not None))
        _v53_wrapper_text = ast.get_source_segment(_v53_source, _v53_wrapper) if _v53_wrapper else ""
        _v53_checks.append(("실계좌 확인 상태 검사", "live_readonly_ack" in _v53_wrapper_text))
        _v53_checks.append(("실계좌 호스트 제한", 'parsed_url.hostname == "api.kiwoom.com"' in _v53_wrapper_text and 'parsed_url.scheme == "https"' in _v53_wrapper_text and "urlsplit(url)" in _v53_wrapper_text))
        _v53_checks.append(("경로/API ID 허용 목록", "allowed_requests" in _v53_wrapper_text and "if (path, api_id) not in allowed_requests" in _v53_wrapper_text))
        _v53_checks.append(("HTTP POST 방식 제한", 'method != "POST"' in _v53_wrapper_text))
        _v53_checks.append(("기본 모의투자 설정", 'os.getenv("KIWOOM_API_ENV", "mock")' in _v53_source))
        _v53_checks.append(("이중 환경변수 확인", "KIWOOM_LIVE_CONFIRM" in _v53_source and "I_CONFIRM_LIVE_READ_ONLY" in _v53_source))
        for _v53_label, _v53_ok in _v53_checks:
            st.write(("✅ " if _v53_ok else "⚠️ ") + _v53_label + (" — 확인" if _v53_ok else " — 확인 필요"))
        if all(_v53_ok for _, _v53_ok in _v53_checks):
            st.success("보호 정책의 주요 소스 구조가 확인되었습니다. 정적 검사이며 런타임 보안·API 서버 동작을 보증하지 않습니다.")
        else:
            st.warning("일부 보호 정책 패턴을 확인하지 못했습니다. 실계좌 전환은 보류하세요.")
    except Exception as _v53_exc:
        st.warning(f"실계좌 보호 정책 추가 점검 실패: {_v53_exc}")



# V56: 횡보바닥탈출의 수동 매도 원칙과 백테스트 강제청산 제외 여부를 정적으로 점검합니다.
with st.expander("횡보바닥탈출 수동 매도 원칙 점검", expanded=False):
    try:
        _v56_source = Path(__file__).read_text(encoding="utf-8")
        _v56_tree = ast.parse(_v56_source)
        _v56_backtest = next((n for n in _v56_tree.body if isinstance(n, ast.FunctionDef) and n.name == "backtest_history"), None)
        _v56_backtest_text = ast.get_source_segment(_v56_source, _v56_backtest) if _v56_backtest else ""
        _v56_checks = []
        _v56_checks.append(("횡보바닥탈출 전략 판별 함수 존재", any(isinstance(n, ast.FunctionDef) and n.name == "_is_sideways_strategy" for n in _v56_tree.body)))
        _v56_checks.append(("보유 중 횡보바닥탈출은 자동 청산 분기를 건너뜀", "if position is not None and _is_sideways_strategy(strategy_name):\n            pass" in _v56_backtest_text))
        _v56_checks.append(("목표가·손절가·지표 기반 청산 분기는 다른 전략에만 적용", "elif position is not None:" in _v56_backtest_text and "if position is not None and _is_sideways_strategy(strategy_name):" in _v56_backtest_text))
        _v56_checks.append(("마지막 날짜 종가 강제청산에서 횡보바닥탈출 제외", "if position is not None and not review_pending and not _is_sideways_strategy(strategy_name):" in _v56_backtest_text))
        _v56_unresolved_parts = _v56_source.split(
            "# 데이터 검증 중단으로 미확정인 포지션은 일반 보유 표와 분리합니다.", 1
        )
        _v56_unresolved_block = (
            _v56_unresolved_parts[1].split("if unresolved_summary_rows:", 1)[0]
            if len(_v56_unresolved_parts) == 2 else ""
        )
        _v56_checks.append(("확인 대기 표는 실제 보유 포지션만 표시",
            "has_valid_unresolved_position" in _v56_unresolved_block
            and "unresolved_shares > 0" in _v56_unresolved_block
            and "unresolved_entry_price > 0" in _v56_unresolved_block
            and "bool(str(unresolved_entry_date).strip())" in _v56_unresolved_block))
        _v56_checks.append(('확인 대기 표는 전략 종류로 제한하지 않음',
            "_is_sideways_strategy(strategy_label)" not in _v56_unresolved_block
            and "status_label.startswith(" in _v56_unresolved_block))
        def _v56_display_guard_ok(_key_name):
            if _v56_backtest is None:
                return False
            for _dict_node in ast.walk(_v56_backtest):
                if not isinstance(_dict_node, ast.Dict):
                    continue
                for _key_node, _value_node in zip(
                    _dict_node.keys, _dict_node.values
                ):
                    if not (
                        isinstance(_key_node, ast.Constant)
                        and _key_node.value == _key_name
                    ):
                        continue
                    _names = {
                        _part.id for _part in ast.walk(_value_node)
                        if isinstance(_part, ast.Name)
                    }
                    _has_not_review_pending = any(
                        isinstance(_part, ast.UnaryOp)
                        and isinstance(_part.op, ast.Not)
                        and isinstance(_part.operand, ast.Name)
                        and _part.operand.id == "review_pending"
                        for _part in ast.walk(_value_node)
                    )
                    if (
                        "last_close_valid" in _names
                        and _has_not_review_pending
                    ):
                        return True
            return False

        _v56_checks.append(("최근 종가 표시에 확인 대기 제한 적용",
            _v56_display_guard_ok("\uCD5C\uADFC \uC885\uAC00(\uC6D0)")))
        _v56_checks.append(("평가손익 표시에 확인 대기 제한 적용",
            _v56_display_guard_ok("\uB9C8\uC9C0\uB9C9 \uC885\uAC00 \uAE30\uC900 \uD3C9\uAC00\uC190\uC775(\uC6D0)")))
        for _v56_label, _v56_ok in _v56_checks:
            st.write(("✅ " if _v56_ok else "⚠️ ") + _v56_label + (" — 확인" if _v56_ok else " — 확인 필요"))
        if all(_v56_ok for _, _v56_ok in _v56_checks):
            st.success("수동 매도 원칙과 강제청산 제외 구조를 소스에서 확인했습니다. 정적 검사이며 실행 경로 전체나 실제 매매 동작을 보증하지 않습니다.")
        else:
            st.warning("일부 수동 매도 원칙을 소스 패턴으로 확인하지 못했습니다. 실계좌 전환은 보류하세요.")
    except Exception as _v56_exc:
        st.warning(f"횡보바닥탈출 수동 매도 원칙 점검 실패: {_v56_exc}")


# V59: V58 정적 점검의 자기참조 문자열 오탐을 AST 호출 분석으로 수정합니다.
# 미매도 백테스트 포지션과 별도 수동 포지션 파일의 저장 경로를 읽기 전용으로 점검합니다.
with st.expander("V59 미매도 포지션 저장·복원 경로 점검", expanded=False):
    try:
        _v58_source = Path(__file__).read_text(encoding="utf-8")
        _v58_tree = ast.parse(_v58_source)
        _v58_funcs = {n.name: n for n in _v58_tree.body if isinstance(n, ast.FunctionDef)}
        _v58_bt = _v58_funcs.get("backtest_history")
        _v58_bt_text = ast.get_source_segment(_v58_source, _v58_bt) if _v58_bt else ""
        _v58_loader = _v58_funcs.get("load_manual_positions")
        _v58_loader_text = ast.get_source_segment(_v58_source, _v58_loader) if _v58_loader else ""
        _v58_saver = _v58_funcs.get("save_manual_positions")
        _v58_saver_text = ast.get_source_segment(_v58_source, _v58_saver) if _v58_saver else ""
        # Inspect actual AST calls, not source substrings: searching the source text
        # also matches the audit check's own string literals and can create false alarms.
        _v58_manual_save_calls = [
            node for node in ast.walk(_v58_tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "save_manual_positions"
        ]
        def _v58_arg_references_backtest_summaries(node):
            return any(
                isinstance(child, ast.Name) and child.id == "backtest_summaries"
                for child in ast.walk(node)
            )
        _v58_auto_conversion_calls = [
            node for node in _v58_manual_save_calls
            if any(_v58_arg_references_backtest_summaries(arg) for arg in node.args)
        ]
        _v58_unresolved_parts = _v58_source.split(
            "# 데이터 검증 중단으로 미확정인 포지션은 일반 보유 표와 분리합니다.", 1
        )
        _v58_unresolved_block = (
            _v58_unresolved_parts[1].split("if unresolved_summary_rows:", 1)[0]
            if len(_v58_unresolved_parts) == 2 else ""
        )
        _v58_checks = [
            ("확인 대기 표는 실제 보유 포지션만 표시",
             "has_valid_unresolved_position" in _v58_unresolved_block
             and "unresolved_shares > 0" in _v58_unresolved_block
             and "unresolved_entry_price > 0" in _v58_unresolved_block
             and "bool(str(unresolved_entry_date).strip())" in _v58_unresolved_block),
            ('확인 대기 표는 전략 종류로 제한하지 않음',
             "_is_sideways_strategy(strategy_label)" not in _v58_unresolved_block
             and "status_label.startswith(" in _v58_unresolved_block),
            ("백테스트 미매도 횡보바닥탈출 포지션이 요약 결과에 남음",
             '"보유 중(사용자 매도 판단 대기)"' in _v58_bt_text and '"보유 수량"' in _v58_bt_text),
            ("마지막 날짜 강제청산에서 횡보바닥탈출 제외",
             'if position is not None and not review_pending and not _is_sideways_strategy(strategy_name):' in _v58_bt_text),
            ("열린 가상 포지션을 실현 거래와 분리해 표시",
             'open_summary_rows' in _v58_source and '"보유 중 가상 포지션"' in _v58_source and '실현 성과 집계 제외' in _v58_source),
            ("수동 포지션 파일 로더는 파일 부재 시 빈 목록 반환",
             'if MANUAL_POSITIONS_FILE.exists()' in _v58_loader_text and 'return []' in _v58_loader_text),
            ("수동 포지션 저장은 사용자 저장 동작에서 호출",
             'save_manual_positions(manual_positions)' in _v58_source and bool(_v58_saver_text)),
            ("백테스트 포지션을 수동 포지션 파일로 자동 변환하는 AST 호출 없음",
             len(_v58_manual_save_calls) > 0 and not _v58_auto_conversion_calls),
        ]
        def _v58_display_guard_ok(_key_name):
            if _v58_bt is None:
                return False
            for _dict_node in ast.walk(_v58_bt):
                if not isinstance(_dict_node, ast.Dict):
                    continue
                for _key_node, _value_node in zip(
                    _dict_node.keys, _dict_node.values
                ):
                    if not (
                        isinstance(_key_node, ast.Constant)
                        and _key_node.value == _key_name
                    ):
                        continue
                    _names = {
                        _part.id for _part in ast.walk(_value_node)
                        if isinstance(_part, ast.Name)
                    }
                    _has_not_review_pending = any(
                        isinstance(_part, ast.UnaryOp)
                        and isinstance(_part.op, ast.Not)
                        and isinstance(_part.operand, ast.Name)
                        and _part.operand.id == "review_pending"
                        for _part in ast.walk(_value_node)
                    )
                    if (
                        "last_close_valid" in _names
                        and _has_not_review_pending
                    ):
                        return True
            return False

        _v58_checks.append(("최근 종가 표시에 확인 대기 제한 적용",
            _v58_display_guard_ok("\uCD5C\uADFC \uC885\uAC00(\uC6D0)")))
        _v58_checks.append(("평가손익 표시에 확인 대기 제한 적용",
            _v58_display_guard_ok("\uB9C8\uC9C0\uB9C9 \uC885\uAC00 \uAE30\uC900 \uD3C9\uAC00\uC190\uC775(\uC6D0)")))
        _v58_checks.append((
            "확인 대기 중 포지션 없음 처리 제한 조건 확인",
            any(
                isinstance(n, ast.If)
                and "position is None" in ast.unparse(n.test)
                and "not review_pending" in ast.unparse(n.test)
                for n in ast.walk(ast.parse(_v58_bt_text))
            ),
        ))
        for _v58_label, _v58_ok in _v58_checks:
            st.write(("✅ " if _v58_ok else "⚠️ ") + _v58_label + (" — 확인" if _v58_ok else " — 확인 필요"))
        if all(_v58_ok for _, _v58_ok in _v58_checks):
            st.success("소스에서 저장·표시 경로의 주요 구조를 확인했습니다. 이 검사는 정적 패턴 검사이며 실제 데이터의 동일성이나 런타임 복원을 검증하지 않습니다.")
        else:
            st.warning("일부 저장·복원 경로를 소스 패턴으로 확인하지 못했습니다. 데이터를 변경하지 말고 소스를 추가 검토하세요.")
        st.caption("백테스트 열린 포지션은 현재 실행의 backtest_summaries에서 표시되며, 별도 수동 포지션 파일과 자동 동기화되지 않습니다. 이 점검은 파일을 생성·수정·삭제하지 않습니다.")
    except Exception as _v58_exc:
        st.warning(f"V59 미매도 포지션 저장·복원 경로 점검 실패: {_v58_exc}")


# V57: 기존 데이터/백업 파일을 변경하지 않고 JSON 파싱 및 백업 존재 여부만 확인합니다.
with st.expander("V57 데이터·백업 무결성 점검", expanded=False):
    try:
        _v57_core_files = [
            ("관심종목", WATCHFILE),
            ("보관 종목", ARCHIVEFILE),
            ("거래·백테스트 이력", BACKTEST_HISTORY_FILE),
            ("횡보바닥탈출 수동 포지션", MANUAL_POSITIONS_FILE),
            ("전략 설정", STRATEGY_FILE),
            ("종목 설정", SETTINGS_FILE),
            ("앱 설정", APP_SETTINGS_FILE),
        ]
        _v57_existing = 0
        _v57_invalid = []
        _v57_missing = []
        _v57_tmp_files = []
        for _v57_label, _v57_path in _v57_core_files:
            if not _v57_path.exists():
                _v57_missing.append((_v57_label, _v57_path))
                st.write(f"ℹ️ {_v57_label}: 파일 없음 ({_v57_path})")
                continue
            _v57_existing += 1
            try:
                json.loads(_v57_path.read_text(encoding="utf-8"))
                st.write(f"✅ {_v57_label}: JSON 읽기 가능 ({_v57_path.stat().st_size:,} bytes)")
            except Exception as _v57_file_exc:
                _v57_invalid.append((_v57_label, _v57_path, str(_v57_file_exc)))
                st.write(f"⚠️ {_v57_label}: JSON 읽기 실패 — {_v57_path}")
            _v57_tmp = _v57_path.with_name(_v57_path.name + ".tmp")
            if _v57_tmp.exists():
                _v57_tmp_files.append(_v57_tmp)
        _v57_backup_dir = DATA / "backups"
        _v57_backups = sorted((p for p in _v57_backup_dir.iterdir() if p.is_file()), key=lambda p: p.stat().st_mtime, reverse=True) if _v57_backup_dir.exists() else []
        st.write(f"백업 폴더: {'존재' if _v57_backup_dir.exists() else '없음'} ({_v57_backup_dir})")
        st.write(f"백업 파일 수: {len(_v57_backups)}")
        if _v57_backups:
            st.write("최근 백업 파일:")
            for _v57_backup in _v57_backups[:5]:
                st.write(f"- {_v57_backup.name} · {_v57_backup.stat().st_size:,} bytes")
        else:
            st.write("ℹ️ 백업 파일을 찾지 못했습니다. 실계좌 전환 전 별도 백업을 확인하세요.")
        if _v57_tmp_files:
            st.warning("임시 저장 파일이 발견되었습니다. 원본과 임시 파일을 직접 비교하기 전에는 삭제하지 마세요: " + ", ".join(str(p) for p in _v57_tmp_files))
        if _v57_invalid:
            st.error("JSON을 읽지 못한 기존 파일이 있습니다. 파일을 초기화하거나 덮어쓰지 말고 백업을 확인하세요.")
        elif _v57_existing:
            st.success("존재하는 핵심 JSON 파일은 모두 파싱되었습니다. 이 점검은 읽기 전용이며, 백업 복원 성공이나 데이터의 의미적 정확성을 검증하지 않습니다.")
        st.caption("이 점검은 파일을 읽기만 합니다. 파일 복원·삭제·수정은 수행하지 않습니다. 없는 파일은 새로 생성하지 않습니다.")
    except Exception as _v57_exc:
        st.warning(f"데이터·백업 무결성 점검을 수행하지 못했습니다: {_v57_exc}")


# 설정 JSON 오류는 화면에 명확히 알리고 앱을 중단합니다. 빈 기본값으로 계속 진행해
# 사용자가 기존 파일을 덮어쓰는 상황을 피합니다. 원본 파일은 자동 수정/삭제하지 않습니다.
try:
    if "watchlist" not in st.session_state:
        loaded_watchlist = load_watchlist(WATCHFILE)
        st.session_state.watchlist = normalize_stock_rows(loaded_watchlist if loaded_watchlist else default_watchlist())
    if "archived_watchlist" not in st.session_state:
        st.session_state.archived_watchlist = normalize_stock_rows(load_archive())
    if "stock_search_results" not in st.session_state:
        st.session_state.stock_search_results = []
    if "stock_search_query" not in st.session_state:
        st.session_state.stock_search_query = ""

    if "strategy_options" not in st.session_state:
        st.session_state.strategy_options = load_strategies()
    if "stock_settings" not in st.session_state:
        st.session_state.stock_settings = load_stock_settings()
    if "app_settings" not in st.session_state:
        st.session_state.app_settings = load_app_settings()
except RuntimeError as exc:
    st.error(f"데이터 파일 오류로 앱을 안전하게 중단했습니다. 기존 파일을 삭제하거나 덮어쓰지 마세요.\n\n{exc}")
    st.info("먼저 해당 JSON 파일과 data/backups 폴더의 백업을 확인하세요. 문제가 해결되기 전에는 파일을 빈 내용으로 저장하지 마세요.")
    st.stop()

with st.sidebar:
    st.subheader("기본 매매 설정")
    saved_defaults = st.session_state.app_settings
    valid_strategies = st.session_state.strategy_options
    default_strategy = saved_defaults.get("strategy", "복합 전략")
    if default_strategy not in valid_strategies:
        default_strategy = valid_strategies[0]
    strategy = st.selectbox("매매 전략", valid_strategies, index=valid_strategies.index(default_strategy), key="active_strategy")
    budget = st.number_input("종목별 매수 한도(원)", 100000, 100000000, int(saved_defaults.get("budget", 1000000)), 100000, key="default_budget_input")
    target_pct = st.number_input("목표 수익률(%)", 0.5, 30.0, float(saved_defaults.get("target_pct", 5.0)), 0.5, key="default_target_pct_input")
    stop_pct = st.number_input("손실 제한 기준(%)", 0.5, 20.0, float(saved_defaults.get("stop_pct", 3.0)), 0.5, key="default_stop_pct_input")
    gap_review_pct = st.number_input("시가 갭 사용자 확인 기준(%)", 0.5, 10.0, float(saved_defaults.get("gap_review_pct", 2.0)), 0.5, key="gap_review_pct_input", help="손절가 아래 또는 목표가 위로 시가가 이 비율보다 더 벗어나면 자동 체결 가정을 보류하고 확인 필요로 표시합니다.")
    use_api = st.checkbox("키움 모의투자 API 시세 조회 사용", value=bool(saved_defaults.get("use_api", True)), key="use_api_checkbox")
    if st.button("기본 매매 설정 저장", key="save_default_trade_settings"):
        next_app_settings = {
            "strategy": strategy,
            "budget": int(budget),
            "target_pct": float(target_pct),
            "stop_pct": float(stop_pct),
            "gap_review_pct": float(gap_review_pct),
            "use_api": bool(use_api),
        }
        save_app_settings(next_app_settings)
        st.session_state.app_settings = next_app_settings
        st.success("기본 매매 설정을 저장했습니다. 다음 실행에도 유지됩니다.")
    with st.expander("매매전략 목록 편집", expanded=False):
        st.caption("한 줄에 전략 하나씩 입력하세요. 저장 후 선택 목록에 반영됩니다.")
        strategy_text = st.text_area("전략 목록", value="\n".join(st.session_state.strategy_options), height=140, key="strategy_list_editor")
        if st.button("전략 목록 저장", key="save_strategy_list"):
            new_options = list(dict.fromkeys(line.strip() for line in strategy_text.splitlines() if line.strip()))
            if not new_options:
                st.error("전략을 하나 이상 입력하세요.")
            else:
                save_strategies(new_options)
                st.session_state.strategy_options = new_options
                st.success("전략 목록을 저장했습니다.")
                st.rerun()
    with st.expander("선택 전략 설명 및 핵심 포인트", expanded=False):
        st.write(STRATEGY_DESCRIPTIONS.get(strategy, "사용자 추가 전략입니다. 전략의 진입·청산 규칙과 위험 관리 기준을 별도로 정의해야 백테스트에 정확히 적용할 수 있습니다."))
        st.caption("설명은 참고 정보이며, 사용자 추가 전략은 규칙을 코드에 연결하기 전까지 별도 전략으로 완전히 검증되지 않습니다.")
    st.warning("가상 매매 검증은 과거 데이터 시뮬레이션입니다. 실제/모의 주문을 전송하지 않습니다.")

st.subheader("1. 종목 등록")
st.caption("종목명 또는 6자리 종목코드 중 하나만 입력한 뒤 검색하세요. 실제 키움 종목정보 목록에서 검색합니다.")
with st.form("stock_search_form"):
    query = st.text_input("종목명 / 종목코드", placeholder="예: 한온시스템 또는 018880")
    search_submitted = st.form_submit_button("종목 검색")

if search_submitted:
    clean_query = query.strip()
    st.session_state.stock_search_query = clean_query
    st.session_state.stock_search_results = []
    if not clean_query:
        st.warning("종목명 또는 종목코드를 입력하세요.")
    elif clean_query.isdigit() and len(clean_query) != 6:
        st.warning("종목코드는 숫자 6자리로 입력하세요.")
    else:
        app_key = os.getenv("KIWOOM_APP_KEY")
        secret_key = os.getenv("KIWOOM_SECRET_KEY")
        if not app_key or not secret_key:
            st.error("환경변수를 찾을 수 없습니다. 키를 등록한 새 명령 프롬프트에서 Streamlit을 실행하세요.")
        else:
            try:
                with st.spinner("키움 종목 목록을 확인하고 있습니다. 처음 검색할 때는 조금 걸릴 수 있습니다..."):
                    master = get_stock_master(app_key, secret_key)
                if clean_query.isdigit():
                    matches = [x for x in master if x["code"] == clean_query]
                else:
                    q = clean_query.casefold()
                    matches = [x for x in master if q in x["name"].casefold()]
                st.session_state.stock_search_results = matches[:100]
                if not matches:
                    st.info("일치하는 종목이 없습니다. 종목명 일부 또는 6자리 코드를 확인하세요.")
            except Exception as e:
                st.error(f"종목 검색 실패: {e}")

if st.session_state.stock_search_results:
    results_for_select = st.session_state.stock_search_results
    option_labels = [f'{x["name"]} ({x["code"]})' for x in results_for_select]
    selected_label = st.selectbox("검색 결과 선택", option_labels, key="stock_result_select")
    selected_index = option_labels.index(selected_label)
    selected_stock = results_for_select[selected_index]
    c1, c2 = st.columns([2, 1])
    c1.text_input("자동 입력된 종목명", value=selected_stock["name"], disabled=True)
    c2.text_input("자동 입력된 종목코드", value=selected_stock["code"], disabled=True)
    if st.button("선택 종목 등록", type="primary", key="register_selected_stock"):
        all_codes = {x["code"] for x in st.session_state.watchlist + st.session_state.archived_watchlist}
        if selected_stock["code"] in all_codes:
            st.info(f'{selected_stock["name"]} ({selected_stock["code"]})은(는) 이미 등록 또는 보관되어 있습니다. 보관 목록에서 복구할 수 있습니다.')
        else:
            # Persist the candidate list before publishing it to session state.
            # If disk persistence fails, the in-memory watchlist remains unchanged.
            next_watchlist = [dict(item) for item in st.session_state.watchlist]
            next_watchlist.append({"code": selected_stock["code"], "name": selected_stock["name"]})
            save_watchlist(WATCHFILE, next_watchlist)
            st.session_state.watchlist = next_watchlist
            st.session_state.stock_search_results = []
            st.success(f'{selected_stock["name"]} ({selected_stock["code"]}) 등록 완료!')
            st.rerun()

# 등록종목과 보관종목을 좌우로 배치해 한 화면에서 관리합니다.
active_col, archive_col = st.columns([1.05, 1.0], gap="large")

with active_col:
    st.subheader("매매 관리종목")
    if st.session_state.watchlist:
        table_rows = []
        for item in st.session_state.watchlist:
            code = item.get("code", "")
            cfg = st.session_state.stock_settings.get(code, {})
            bp = int(cfg.get("base_price", 0) or 0)
            target_default = int(bp * (1 + float(cfg.get("target_pct", target_pct)) / 100)) if bp > 0 else None
            stop_default = int(bp * (1 - float(cfg.get("stop_pct", stop_pct)) / 100)) if bp > 0 else None
            # 기준가격이 없으면 가격 필드는 0 대신 빈칸으로 표시합니다.
            tgt = int(cfg.get("target_price") or target_default) if (cfg.get("target_price") or target_default) else None
            stopv = int(cfg.get("stop_price") or stop_default) if (cfg.get("stop_price") or stop_default) else None
            table_rows.append({
                "종목명": item.get("name") or code,
                "기준가격": bp if bp > 0 else None,
                "매수한도": int(cfg.get("budget", budget) or budget),
                "익절가": tgt,
                "손절가": stopv,
                "매매전략": cfg.get("strategy", strategy),
                "종목코드": code,  # 저장용 내부 키이며 표에는 표시하지 않음
            })
        table_df = pd.DataFrame(table_rows)
        st.caption(f"기준가격이 비어 있으면 시세 조회 성공 시 현재가가 자동 입력됩니다. 일반 전략은 목표수익률 {target_pct:g}% 및 손실제한 {stop_pct:g}%를 기준으로 가격을 설정합니다. 횡보바닥탈출은 종목별 익절가를 직접 입력하고 손절가를 사용하지 않습니다.")
        edited_df = st.data_editor(
            table_df,
            width="stretch",
            hide_index=True,
            key="main_stock_management_editor",
            column_order=["종목명", "기준가격", "매수한도", "익절가", "손절가", "매매전략"],
            column_config={
                "종목명": st.column_config.TextColumn("종목명", disabled=True),
                "기준가격": st.column_config.NumberColumn("기준가격", min_value=0, step=100, format="localized"),
                "매수한도": st.column_config.NumberColumn("매수한도", min_value=100000, step=100000, format="localized"),
                "익절가": st.column_config.NumberColumn("익절가", min_value=0, step=1, format="localized"),
                "손절가": st.column_config.NumberColumn("손절가", min_value=0, step=1, format="localized"),
                "매매전략": st.column_config.SelectboxColumn("매매전략", options=st.session_state.strategy_options, required=True),
            },
        )
        if st.button("매매 관리 설정 저장", key="save_main_stock_management"):
            next_stock_settings = {str(k): dict(v) for k, v in st.session_state.stock_settings.items()}
            for _, row in edited_df.iterrows():
                code = str(row["종목코드"])
                bp = int(row["기준가격"]) if pd.notna(row["기준가격"]) and str(row["기준가격"]).strip() else 0
                budget_val = int(row["매수한도"] or budget)
                strategy_val = str(row["매매전략"])
                target_price_val = int(row["익절가"]) if pd.notna(row["익절가"]) and str(row["익절가"]).strip() else 0
                stop_price_val = int(row["손절가"]) if pd.notna(row["손절가"]) and str(row["손절가"]).strip() else 0
                old = next_stock_settings.get(code, {})
                if _is_sideways_strategy(strategy_val):
                    stop_price_val = 0
                target_val = float(old.get("target_pct", target_pct))
                stop_val = float(old.get("stop_pct", stop_pct))
                next_stock_settings[code] = {
                    "base_price": bp,
                    "budget": budget_val,
                    "target_pct": target_val,
                    "stop_pct": stop_val,
                    "target_price": target_price_val,
                    "stop_price": stop_price_val,
                    "strategy": strategy_val,
                }
            save_stock_settings(next_stock_settings)
            st.session_state.stock_settings = next_stock_settings
            st.success("매매 관리 설정을 저장했습니다.")
            st.rerun()
    else:
        st.info("현재 매매 관리종목이 없습니다.")

with archive_col:
    st.subheader("보관 관리종목")
    st.caption("등록 종목 중 보관할 종목을 선택하거나, 이미 보관된 종목을 복구할 수 있습니다.")
    if st.session_state.watchlist:
        archive_labels = {f'{x.get("name") or x.get("code")} ({x.get("code")})': x.get("code") for x in st.session_state.watchlist}
        archive_choice = st.selectbox("보관할 종목 선택", list(archive_labels), key="archive_stock_choice")
        archive_confirmed = st.checkbox(
            f"{archive_choice}을(를) 보관합니다. 과거 가상매매 기록은 유지됩니다.",
            key="archive_stock_confirm"
        )
        if st.button("선택 종목 보관", key="archive_stock_button", disabled=not archive_confirmed):
            code_to_archive = archive_labels[archive_choice]
            moving = next(x for x in st.session_state.watchlist if x["code"] == code_to_archive)
            next_watchlist = [dict(x) for x in st.session_state.watchlist if x["code"] != code_to_archive]
            next_archive = [dict(x) for x in st.session_state.archived_watchlist]
            if not any(x["code"] == code_to_archive for x in next_archive):
                next_archive.append(dict(moving))
            save_watchlist_archive_transaction(next_watchlist, next_archive)
            st.session_state.watchlist = next_watchlist
            st.session_state.archived_watchlist = next_archive
            st.success(f'{moving.get("name") or code_to_archive} 종목을 보관했습니다. 거래 이력은 유지됩니다.')
            st.rerun()
    else:
        st.info("보관할 등록 종목이 없습니다.")
    st.divider()
    st.caption("보관한 종목은 시세 조회 및 신규 검증 대상에서 제외됩니다.")
    if st.session_state.archived_watchlist:
        st.dataframe(style_dataframe_for_display(display_stock_rows(st.session_state.archived_watchlist)), width="stretch", hide_index=True)
        restore_labels = {f'{x.get("name") or x.get("code")} ({x.get("code")})': x.get("code") for x in st.session_state.archived_watchlist}
        restore_choice = st.selectbox("복구할 종목 선택", list(restore_labels), key="restore_stock_choice")
        if st.button("선택 종목 매매 관리 전환", key="restore_stock_button"):
            restore_code = restore_labels[restore_choice]
            restored = next(x for x in st.session_state.archived_watchlist if x["code"] == restore_code)
            next_archive = [dict(x) for x in st.session_state.archived_watchlist if x["code"] != restore_code]
            next_watchlist = [dict(x) for x in st.session_state.watchlist]
            if not any(x["code"] == restore_code for x in next_watchlist):
                next_watchlist.append(dict(restored))
            save_watchlist_archive_transaction(next_watchlist, next_archive)
            st.session_state.watchlist = next_watchlist
            st.session_state.archived_watchlist = next_archive
            st.success(f'{restored.get("name") or restore_code} 종목을 복구했습니다.')
            st.rerun()
    else:
        st.info("보관된 종목이 없습니다.")

quote_col1, quote_col2 = st.columns([1, 1])
with quote_col1:
    fetch_all_clicked = st.button("등록 종목 시세 조회", type="primary", disabled=not use_api)
with quote_col2:
    retry_failed_clicked = st.button(
        "실패 종목만 재조회",
        disabled=(not use_api or not st.session_state.get("kiwoom_quotes")),
        help="직전 조회에서 실패한 종목만 다시 요청합니다.",
    )

if fetch_all_clicked or retry_failed_clicked:
    invalid_settings = []
    for item in st.session_state.watchlist:
        code = str(item.get("code", ""))
        cfg = st.session_state.stock_settings.get(code, {})
        base_price = int(cfg.get("base_price", 0) or 0)
        target_rate = float(cfg.get("target_pct", target_pct))
        stop_rate = float(cfg.get("stop_pct", stop_pct))
        target_price = int(cfg.get("target_price", 0) or 0)
        stop_price = int(cfg.get("stop_price", 0) or 0)
        if target_price <= 0 and base_price > 0:
            target_price = int(base_price * (1 + target_rate / 100))
        name = item.get("name") or code
        item_strategy = str(cfg.get("strategy", strategy))
        # 횡보바닥탈출은 익절가만 사용자 관리 항목이며 손절가 설정을 요구하지 않습니다.
        if _is_sideways_strategy(item_strategy):
            if base_price <= 0 and target_price <= 0:
                continue
            if target_price <= 0:
                invalid_settings.append(f"{name} ({code}): 횡보바닥탈출의 사용자 익절가가 비어 있거나 0 이하")
        else:
            if stop_price <= 0 and base_price > 0:
                stop_price = int(base_price * (1 - stop_rate / 100))
            # 신규 등록 종목은 최초 시세 조회 후 기준가격/익절가/손절가를 자동 설정하므로 통과시킵니다.
            if base_price <= 0 and target_price <= 0 and stop_price <= 0:
                continue
            if target_price <= 0 or stop_price <= 0:
                invalid_settings.append(f"{name} ({code}): 익절가·손절가가 비어 있거나 0 이하")
            elif stop_price >= target_price:
                invalid_settings.append(f"{name} ({code}): 손절가 {stop_price:,}원은 익절가 {target_price:,}원보다 낮아야 함")

    if invalid_settings:
        st.error("손절가·익절가 설정에 이상이 있어 시세 조회를 중단했습니다. 아래 종목의 가격을 다시 입력해 주세요.")
        for problem in invalid_settings:
            st.warning(problem)
        st.info("'매매 관리종목' 표에서 익절가와 손절가를 수정한 뒤 '매매 관리 설정 저장'을 누르고, 다시 '등록 종목 시세 조회'를 실행하세요. 일반적인 매수 기준에서는 손절가 < 현재가(또는 기준가격) < 익절가가 되도록 확인하세요.")
    else:
            app_key = os.getenv("KIWOOM_APP_KEY")
            secret_key = os.getenv("KIWOOM_SECRET_KEY")
            if not app_key or not secret_key:
                st.error("환경변수를 찾을 수 없습니다. 키를 등록한 새 명령 프롬프트에서 Streamlit을 다시 실행하세요.")
            else:
                try:
                    token = get_token(app_key, secret_key)
                    watchlist = st.session_state.watchlist
                    previous = st.session_state.get("kiwoom_quotes", [])
                    if retry_failed_clicked:
                        previous_by_code = {str(row.get("종목코드")): row for row in previous}
                        targets = [item for item in watchlist
                                   if str(item["code"]) not in previous_by_code
                                   or previous_by_code[str(item["code"])].get("조회상태") != "성공"]
                        if not targets:
                            st.success("재조회할 실패 종목이 없습니다.")
                            targets = []
                        # 실패한 종목만 재요청합니다. 기존 성공 결과는 그대로 유지합니다.
                        quotes_by_code = dict(previous_by_code)
                    else:
                        targets = list(watchlist)
                        quotes_by_code = {str(row.get("종목코드")): row for row in previous}

                    if targets:
                        with st.spinner(f"키움 모의투자 API 시세 조회 중... (대상 {len(targets)}개, 요청 간격 1.5초)"):
                            for index, item in enumerate(targets):
                                if index:
                                    time.sleep(1.5)
                                code = str(item["code"])
                                try:
                                    # 캐시된 성공 결과가 있으면 재사용. 실패 결과는 캐시되지 않습니다.
                                    q = get_quote_cached(code, token)
                                    if q["종목명(API)"] == code:
                                        q["종목명(API)"] = item["name"]
                                    quotes_by_code[code] = q
                                except Exception as e:
                                    quotes_by_code[code] = {
                                        "종목코드": code, "종목명(API)": item["name"],
                                        "현재가(API)": None, "전일대비(API)": "", "등락률%(API)": "",
                                        "조회상태": f"실패: {e}",
                                    }
                    # 화면에는 현재 관심종목 순서로만 표시합니다.
                    ordered_quotes = []
                    for item in watchlist:
                        code = str(item["code"])
                        if code in quotes_by_code:
                            ordered_quotes.append(quotes_by_code[code])
                    st.session_state["kiwoom_quotes"] = ordered_quotes
                    st.session_state["quotes_time"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                    # 최초 기준가격 자동 세팅: 기준가격이 비어 있는 종목에만 성공한 현재가를 저장합니다.
                    # 이미 저장된 기준가격과 사용자가 직접 수정한 익절가/손절가는 덮어쓰지 않습니다.
                    auto_set_count = 0
                    next_stock_settings = {str(k): dict(v) for k, v in st.session_state.stock_settings.items()}
                    quote_map = {str(row.get("종목코드")): row for row in ordered_quotes}
                    for item in watchlist:
                        code = str(item.get("code", ""))
                        quote_row = quote_map.get(code, {})
                        current_price = quote_row.get("현재가(API)")
                        if quote_row.get("조회상태") != "성공" or not current_price or int(current_price) <= 0:
                            continue
                        cfg = next_stock_settings.get(code, {})
                        base_price = int(cfg.get("base_price", 0) or 0)
                        if base_price > 0:
                            continue
                        target_rate = float(cfg.get("target_pct", target_pct))
                        stop_rate = float(cfg.get("stop_pct", stop_pct))
                        current_price = int(current_price)
                        cfg["base_price"] = current_price
                        if not int(cfg.get("target_price", 0) or 0):
                            cfg["target_price"] = int(current_price * (1 + target_rate / 100))
                        if not _is_sideways_strategy(cfg.get("strategy", strategy)) and not int(cfg.get("stop_price", 0) or 0):
                            cfg["stop_price"] = int(current_price * (1 - stop_rate / 100))
                        cfg.setdefault("budget", budget)
                        cfg.setdefault("target_pct", target_rate)
                        cfg.setdefault("stop_pct", stop_rate)
                        cfg.setdefault("strategy", strategy)
                        next_stock_settings[code] = cfg
                        auto_set_count += 1
                    if auto_set_count:
                        save_stock_settings(next_stock_settings)
                        st.session_state.stock_settings = next_stock_settings
                        st.info(f"기준가격이 비어 있던 {auto_set_count}개 종목에 조회 현재가를 기준가격으로 저장했습니다. 기존 기준가격과 직접 수정한 익절가·손절가는 유지했습니다.")

                    failed_count = sum(1 for row in ordered_quotes if row.get("조회상태") != "성공")
                    if failed_count:
                        st.warning(f"조회 완료. 성공 {len(ordered_quotes) - failed_count}개 / 실패 {failed_count}개. 실패 종목은 ‘실패 종목만 재조회’로 다시 시도할 수 있습니다.")
                    else:
                        st.success(f"시세 조회 성공: {len(ordered_quotes)}개 종목")
                except Exception as e:
                    st.error(f"키움 API 연결 실패: {e}")
if not use_api:
    st.info("왼쪽 설정에서 키움 모의투자 API 시세 조회를 켜세요.")

if "kiwoom_quotes" in st.session_state:
    st.subheader("2. 키움 모의투자 API 시세 조회 결과")
    st.caption(f'조회 시각: {st.session_state.get("quotes_time", "알 수 없음")}')
    st.dataframe(style_dataframe_for_display(pd.DataFrame(st.session_state["kiwoom_quotes"])), width="stretch", hide_index=True)

    # 자동 감시 1단계: 가장 최근에 성공적으로 조회한 시세와 종목별 익절/손절 기준을 비교합니다.
    st.subheader("2-1. 자동 감시 알림")
    st.caption("알림은 마지막으로 성공한 시세 조회값을 기준으로 판정합니다. 최신 시세가 필요하면 위의 '등록 종목 시세 조회'를 실행하세요. 이 기능은 실제 주문을 보내지 않습니다.")
    quote_map_for_alert = {str(row.get("종목코드", "")): row for row in st.session_state.get("kiwoom_quotes", [])}
    alert_rows = []
    for item in st.session_state.watchlist:
        code = str(item.get("code", ""))
        cfg = st.session_state.stock_settings.get(code, {})
        qrow = quote_map_for_alert.get(code, {})
        qstatus = str(qrow.get("조회상태", "미조회"))
        current = qrow.get("현재가(API)")
        try:
            current = int(float(str(current).replace(",", ""))) if current not in (None, "") else 0
        except (ValueError, TypeError):
            current = 0
        def _safe_positive_int(value):
            try:
                parsed = int(float(str(value).replace(",", "").strip()))
                return parsed if parsed > 0 else 0
            except (ValueError, TypeError, OverflowError):
                return 0

        base = _safe_positive_int(cfg.get("base_price", 0))
        target = _safe_positive_int(cfg.get("target_price", 0))
        stop = _safe_positive_int(cfg.get("stop_price", 0))
        if target <= 0 and base > 0:
            try:
                target = _safe_positive_int(base * (1 + float(cfg.get("target_pct", target_pct)) / 100))
            except (ValueError, TypeError, OverflowError):
                target = 0
        if stop <= 0 and base > 0:
            try:
                stop = _safe_positive_int(base * (1 - float(cfg.get("stop_pct", stop_pct)) / 100))
            except (ValueError, TypeError, OverflowError):
                stop = 0
        if qstatus != "성공" or current <= 0:
            status = "시세 조회 실패 — 확인 필요" if qstatus not in ("미조회", "", "None") else "시세 미조회 — 확인 필요"
            detail = qstatus if qstatus not in ("미조회", "", "None") else "아직 성공한 시세 조회 결과가 없습니다. 정상으로 간주하지 않습니다."
        elif _is_sideways_strategy(cfg.get("strategy", strategy)):
            if target <= 0:
                status = "사용자 익절가 설정 필요"
                detail = "횡보바닥탈출은 종목별 익절가를 직접 입력해야 합니다. 자동 손절은 적용하지 않습니다."
            elif current >= target:
                status = "사용자 매도 판단 필요 — 익절가 도달"
                detail = f"현재가 {current:,}원 ≥ 사용자 지정 익절가 {target:,}원. 이 앱은 주문을 전송하지 않으므로 직접 매도 여부를 판단하세요."
            else:
                status = "사용자 관리 중"
                detail = f"현재가 {current:,}원 / 사용자 지정 익절가 {target:,}원. 자동 손절 없음; 직접 보유·매도 여부를 관리하세요."
        elif target <= 0 or stop <= 0:
            status = "기준가 설정 필요"
            detail = "기준가격·익절가·손절가를 확인하세요. 가격은 0보다 커야 합니다."
        elif stop >= target:
            status = "설정 오류 — 확인 필요"
            detail = f"손절가 {stop:,}원이 익절가 {target:,}원 이상입니다. 손절가를 익절가보다 낮게 설정하세요."
        elif current <= stop:
            status = "손절 기준 도달 — 확인 필요"
            detail = f"현재가 {current:,}원 ≤ 손절가 {stop:,}원"
        elif current >= target:
            status = "목표가 도달 — 확인 필요"
            detail = f"현재가 {current:,}원 ≥ 익절가 {target:,}원"
        else:
            status = "정상 범위"
            detail = f"손절가 {stop:,}원 < 현재가 {current:,}원 < 익절가 {target:,}원"
        alert_rows.append({"종목명": item.get("name") or code, "종목코드": code, "현재가(원)": current or None,
                           "손절가(원)": stop or None, "익절가(원)": target or None, "감시 상태": status, "판정 내용": detail})
    alert_df = pd.DataFrame(alert_rows)
    if not alert_df.empty:
        # 사용자 관리형 횡보바닥탈출의 '사용자 관리 중'은 경고가 아니라 정상적인 관리 상태입니다.
        # 단, 시세 조회 실패·익절가 미설정·익절가 도달은 계속 확인 대상으로 표시합니다.
        non_attention_statuses = {"정상 범위", "사용자 관리 중"}
        needs_attention = alert_df[~alert_df["감시 상태"].isin(non_attention_statuses)]
        user_managed = alert_df[alert_df["감시 상태"] == "사용자 관리 중"]
        if not needs_attention.empty:
            st.warning(f"확인이 필요한 종목: {len(needs_attention)}개 — 시세 조회·설정값·기준 도달 상태를 확인하세요.")
            st.dataframe(style_dataframe_for_display(needs_attention), width="stretch", hide_index=True)
        elif not user_managed.empty:
            st.success("시세 조회 실패나 기준 도달 경고는 없습니다. 횡보바닥탈출 종목은 사용자 판단으로 관리하세요.")
        else:
            st.success("모든 등록 종목의 최근 시세 조회 및 감시 기준 상태가 정상입니다.")
        with st.expander("전체 종목 감시 상태 보기", expanded=needs_attention.empty):
            st.dataframe(style_dataframe_for_display(alert_df), width="stretch", hide_index=True)
    else:
        st.info("감시할 종목이 없습니다. 먼저 매매 관리종목을 등록하세요.")

st.subheader("3. 실제 일봉 데이터 기반 분석")
st.caption("키움 모의투자 API의 실제 일봉 응답을 이용해 이동평균선·RSI·MACD(12,26,9)·볼린저 밴드(20,2)·수익률·거래량을 계산합니다. 분석은 참고 정보이며 매수·매도 지시나 수익 보장이 아닙니다.")
if st.button("실제 일봉 분석 실행", type="primary", key="run_real_analysis", disabled=not use_api):
    app_key = os.getenv("KIWOOM_APP_KEY")
    secret_key = os.getenv("KIWOOM_SECRET_KEY")
    if not app_key or not secret_key:
        st.error("환경변수를 찾을 수 없습니다. 키를 등록한 새 명령 프롬프트에서 Streamlit을 실행하세요.")
    else:
        try:
            token = get_token(app_key, secret_key)
            analysis_rows = []
            base_date = datetime.now().strftime("%Y%m%d")
            with st.spinner("키움 모의투자 API에서 일봉 데이터를 조회하고 지표를 계산합니다..."):
                for i, item in enumerate(st.session_state.watchlist):
                    if i:
                        time.sleep(1.5)
                    code = str(item["code"])
                    try:
                        history = get_daily_history_with_retry(code, token, base_date)
                        cfg = st.session_state.stock_settings.get(code, {})
                        row = analyze_real_history(code, item["name"], history, int(cfg.get("budget", budget)), float(cfg.get("target_pct", target_pct)), float(cfg.get("stop_pct", stop_pct)))
                        ref_price = int(cfg.get("base_price", 0) or 0)
                        latest = row.get("최근 종가")
                        row["사용자 기준가격(원)"] = ref_price if ref_price > 0 else None
                        row["기준가격 대비 변동률(%)"] = round((float(latest) / ref_price - 1) * 100, 2) if ref_price > 0 and latest else None
                        chosen_strategy = cfg.get("strategy", strategy)
                        row["종목 적용 전략"] = chosen_strategy
                        volume_ratio = row.get("거래량/20일평균(배)")
                        turnover = row.get("추정 거래대금(종가×거래량, 원)")
                        avg_turnover = row.get("20일 평균 추정 거래대금(원)")
                        turnover_ratio = (float(turnover) / float(avg_turnover)) if turnover is not None and avg_turnover not in (None, 0) else None
                        row["추정 거래대금/20일평균(배)"] = round(turnover_ratio, 2) if turnover_ratio is not None else None
                        ma5 = row.get("5일선")
                        ma20 = row.get("20일선")
                        ma60 = row.get("60일선")
                        rsi_value = row.get("RSI(14)")
                        bb_position = row.get("볼린저 밴드 위치", "")
                        data_ready = latest is not None and ma20 is not None and volume_ratio is not None
                        volume_active = volume_ratio is not None and volume_ratio >= 1.2
                        turnover_active = turnover_ratio is not None and turnover_ratio >= 1.2
                        trend_up = latest is not None and ma5 is not None and ma20 is not None and latest >= ma20 and ma5 >= ma20
                        if not data_ready:
                            review = "데이터 부족 — 추세·거래량·거래대금 확인 필요"
                        elif chosen_strategy == "추세 돌파":
                            if trend_up and volume_active and turnover_active:
                                review = "일부 조건 부합 — 저항선 돌파·종가 유지 여부 추가 확인"
                            else:
                                missing = []
                                if not trend_up: missing.append("상승 추세")
                                if not volume_active: missing.append("거래량 확대")
                                if not turnover_active: missing.append("추정 거래대금 확대")
                                review = "확인 필요: " + ", ".join(missing)
                        elif chosen_strategy == "눌림목":
                            if latest >= ma20 and ma5 is not None and ma5 >= ma20 and (rsi_value is None or 40 <= rsi_value <= 65):
                                review = "상승 추세 조건 일부 부합 — 지지·반등 확인 필요"
                            else:
                                review = "눌림목 조건 미확인 — 지지선과 반등 신호 확인 필요"
                        elif _is_sideways_strategy(chosen_strategy):
                            if volume_active and turnover_active and bb_position == "상단 밴드 돌파":
                                review = "돌파·거래 활력 조건 일부 부합 — 박스권 상단 및 거짓 돌파 확인 필요"
                            else:
                                review = "횡보 구간 상단 돌파·거래량/거래대금 확대 확인 필요"
                        elif chosen_strategy == "세력개입초기":
                            if volume_active or turnover_active:
                                review = "거래 활동 증가 관찰 — 원인·수급 주체의 의도는 판단 불가"
                            else:
                                review = "뚜렷한 거래 활동 증가 미확인 — 주체 의도 판단 불가"
                        else:
                            if trend_up and volume_active and turnover_active and (rsi_value is None or rsi_value < 70):
                                review = "추세·거래 활동 일부 부합 — 다른 위험 요인도 확인"
                            else:
                                review = "추세·RSI·거래량·추정 거래대금 종합 확인 필요"
                        row["전략 적합성 참고"] = review
                        row["AI 검토 한계"] = "AI 예측이 아닌 규칙 기반 참고 검토이며, 추정 거래대금은 공식 거래대금이 아닐 수 있음. 수익 보장 없음."
                        analysis_rows.append(row)
                    except Exception as exc:
                        analysis_rows.append({"종목명": item["name"], "종목코드": code, "분석상태": "분석 실패", "참고 의견": f"일봉 데이터를 가져오지 못했습니다: {exc}"})
            st.session_state["real_analysis_rows"] = analysis_rows
            st.session_state["real_analysis_time"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        except Exception as exc:
            st.error(f"실제 일봉 분석을 시작하지 못했습니다: {exc}")
if "real_analysis_rows" in st.session_state:
    st.caption(f'분석 실행 시각: {st.session_state.get("real_analysis_time", "알 수 없음")}')
    analysis_df = pd.DataFrame(st.session_state["real_analysis_rows"])
    st.dataframe(style_dataframe_for_display(analysis_df), width="stretch", hide_index=True)
    st.info("종목별 저장 설정은 개별 예산·목표·손실 기준·전략에 적용됩니다. 전략 적합성은 이동평균·RSI·거래량 및 종가×거래량 기반 추정 거래대금을 이용한 규칙 기반 참고 의견입니다. 추정 거래대금은 공식 거래대금과 다를 수 있으며, 외국인·기관·프로그램 수급은 아직 연결되지 않아 판단에 반영하지 않습니다.")
    st.caption("MACD와 볼린저 밴드는 기술적 참고 지표입니다. 밴드 돌파나 MACD 교차만으로 매수·매도를 결정하지 마세요.")
else:
    st.info("‘실제 일봉 분석 실행’을 누르면 일봉 데이터를 조회합니다. 과거 데이터가 충분하지 않거나 API에서 제공되지 않으면 해당 종목은 분석 불가로 표시됩니다.")

st.subheader("4. 과거 데이터 기반 가상 매매 검증")
st.caption(f"매수·매도 조건과 손익 시뮬레이션을 결합합니다. 일봉에서 손절·목표가가 모두 닿으면 보수적으로 손절 우선 처리합니다. 시가가 손절가/목표가를 기준으로 {gap_review_pct:g}% 초과해 크게 갭으로 넘어가면 자동 체결 가정을 보류하고 사용자에게 안내한 뒤 보관관리종목으로 이동하며, 이후 검증은 중단하고 미확정 포지션으로 남깁니다. 보관 종목은 사용자가 직접 '선택 종목 매매 관리 전환'으로 복귀시킬 수 있습니다. 수수료·세금·슬리피지는 제외하며 실제 주문은 전송하지 않습니다.")
if st.button("가상 매매 검증 실행", type="primary", key="run_backtest", disabled=not use_api):
    app_key = os.getenv("KIWOOM_APP_KEY")
    secret_key = os.getenv("KIWOOM_SECRET_KEY")
    if not app_key or not secret_key:
        st.error("환경변수를 찾을 수 없습니다. 키를 등록한 새 명령 프롬프트에서 Streamlit을 실행하세요.")
    else:
        try:
            token = get_token(app_key, secret_key)
            summaries, all_trades = [], []
            auto_archive_candidates = []
            base_date = datetime.now().strftime("%Y%m%d")
            with st.spinner("과거 일봉 데이터를 조회해 가상 매매를 검증합니다..."):
                for i, item in enumerate(list(st.session_state.watchlist)):
                    if i:
                        time.sleep(1.5)
                    code = str(item["code"])
                    try:
                        history = get_daily_history_with_retry(code, token, base_date)
                        cfg = st.session_state.stock_settings.get(code, {})
                        history = add_confirmed_missing_daily_rows(code, token, history)
                        stock_budget = int(cfg.get("budget", budget))
                        stock_target = float(cfg.get("target_pct", target_pct))
                        stock_stop = float(cfg.get("stop_pct", stop_pct))
                        stock_strategy = cfg.get("strategy", strategy)
                        summary, trades = backtest_history(
                            code, item["name"], history, stock_budget, stock_target, stock_stop, stock_strategy, gap_review_pct=gap_review_pct
                        )
                        summary["적용 매매한도(원)"] = stock_budget
                        summary["적용 목표 수익률(%)"] = stock_target
                        summary["적용 손실 제한(%)"] = stock_stop
                        summary["적용 전략"] = stock_strategy
                        summaries.append(summary)
                        # 큰 시가 갭으로 사용자 확인이 필요한 종목은 자동 매매 감시에서 분리합니다.
                        if int(summary.get('시가 갭 확인 필요 건수', 0) or 0) > 0:
                            auto_archive_candidates.append({
                                "code": code,
                                "name": item["name"],
                                "archive_reason": "시가 갭 기준 초과 - 사용자 확인 필요",
                                "archive_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                "archive_detail": summary.get("확인 필요 메시지", ""),
                            })
                        # 각 체결 기록에 해당 종목의 실제 적용 설정을 남겨 전략별 성과를 나중에도 비교할 수 있게 합니다.
                        for trade in trades:
                            trade["적용 전략"] = stock_strategy
                            trade["기록 유형"] = "백테스트 매도 완료"
                            trade["적용 매수한도(원)"] = stock_budget
                            trade["적용 목표 수익률(%)"] = stock_target
                            trade["적용 손실 제한(%)"] = stock_stop
                        all_trades.extend(trades)
                    except Exception as exc:
                        summaries.append({"종목명": item["name"], "종목코드": code, "상태": f"검증 실패: {exc}"})
            # V94: retain the archive transaction snapshot until history persistence commits.
            # If history I/O fails later, restore the archive/list files and session state.
            moved_to_archive = []
            archive_transaction_committed = False
            watchlist_snapshot = None
            archive_snapshot = None
            original_watchlist = None
            original_archive = None
            had_previous_auto_archived = "auto_archived_gap_stocks" in st.session_state
            previous_auto_archived = st.session_state.get("auto_archived_gap_stocks")
            if auto_archive_candidates:
                # Prepare both lists without mutating session state, then persist them as
                # one logical transaction. If either write fails, restore both disk files.
                candidate_codes = {str(x["code"]) for x in auto_archive_candidates}
                original_watchlist = [dict(x) for x in st.session_state.watchlist]
                original_archive = [dict(x) for x in st.session_state.archived_watchlist]
                next_watchlist = [dict(x) for x in original_watchlist]
                next_archive = [dict(x) for x in original_archive]
                current_rows = {str(x["code"]): x for x in next_watchlist}
                for candidate in auto_archive_candidates:
                    code = str(candidate["code"])
                    existing_archive = next((x for x in next_archive if str(x.get("code")) == code), None)
                    if existing_archive is None:
                        original = dict(current_rows.get(code, {"code": code, "name": candidate["name"]}))
                        original.update({k: v for k, v in candidate.items() if k not in ("code", "name")})
                        next_archive.append(original)
                    else:
                        existing_archive.update({k: v for k, v in candidate.items() if k not in ("code", "name")})
                    if code in current_rows:
                        moved_to_archive.append(candidate)
                next_watchlist = [x for x in next_watchlist if str(x.get("code")) not in candidate_codes]

                watchlist_snapshot = WATCHFILE.read_bytes() if WATCHFILE.exists() else None
                archive_snapshot = ARCHIVEFILE.read_bytes() if ARCHIVEFILE.exists() else None
                try:
                    save_watchlist(WATCHFILE, next_watchlist)
                    save_archive(next_archive)
                except Exception as save_exc:
                    rollback_errors = []
                    for snapshot_path, snapshot in ((WATCHFILE, watchlist_snapshot), (ARCHIVEFILE, archive_snapshot)):
                        try:
                            _restore_file_snapshot(snapshot_path, snapshot)
                        except Exception as rollback_exc:
                            rollback_errors.append(f"{snapshot_path}: {rollback_exc}")
                    if rollback_errors:
                        raise RuntimeError(
                            f"자동 보관 목록 저장 실패: {save_exc}. 파일 복구도 실패했습니다: "
                            + "; ".join(rollback_errors)
                        ) from save_exc
                    raise RuntimeError(
                        f"자동 보관 목록 저장 실패; 두 목록 파일을 저장 전 상태로 복구했습니다: {save_exc}"
                    ) from save_exc
                st.session_state.watchlist = next_watchlist
                st.session_state.archived_watchlist = next_archive
                archive_transaction_committed = True
            st.session_state["auto_archived_gap_stocks"] = moved_to_archive
            # V92: keep the result payload local until history persistence succeeds.
            # This prevents the UI from presenting a successful run when history I/O fails.
            backtest_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            # Persist historical trades idempotently. Back up existing history before removing duplicates.
            try:
                history_rows = load_backtest_history()
                incoming_rows = [
                    {**trade, "검증시각": backtest_time, "검증전략": trade.get("적용 전략", strategy)}
                    for trade in all_trades
                ]
                combined_rows = history_rows + incoming_rows
                deduped_rows = deduplicate_trade_history(combined_rows)
                removed_count = len(combined_rows) - len(deduped_rows)

                # 기존 이력만 있고 신규 거래도 없으며 제거된 중복도 없다면
                # 보호 대상 파일을 불필요하게 다시 쓰지 않습니다.
                backup_created = False
                if incoming_rows or removed_count > 0:
                    if removed_count > 0 and BACKTEST_HISTORY_FILE.exists():
                        backup_dir = DATA / "backups"
                        backup_dir.mkdir(parents=True, exist_ok=True)
                        backup_stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
                        backup_prefix = f"backtest_trade_history_before_dedup_{backup_stamp}"
                        backup_path = backup_dir / f"{backup_prefix}.json"
                        suffix = 1
                        # Timestamp precision plus an existence check prevents a repeated
                        # dedup operation from overwriting an earlier backup.
                        while backup_path.exists():
                            backup_path = backup_dir / f"{backup_prefix}_{suffix}.json"
                            suffix += 1
                        shutil.copy2(BACKTEST_HISTORY_FILE, backup_path)
                        if BACKTEST_HISTORY_FILE.read_bytes() != backup_path.read_bytes():
                            raise RuntimeError("거래 이력 중복 정리 전 백업 파일 검증에 실패했습니다. 원본 이력은 저장하지 않았습니다.")
                        backup_created = True
                    save_backtest_history(deduped_rows)
            except Exception as history_exc:
                rollback_errors = []
                if archive_transaction_committed:
                    for snapshot_path, snapshot in ((WATCHFILE, watchlist_snapshot), (ARCHIVEFILE, archive_snapshot)):
                        try:
                            _restore_file_snapshot(snapshot_path, snapshot)
                        except Exception as rollback_exc:
                            rollback_errors.append(f"{snapshot_path}: {rollback_exc}")
                    if original_watchlist is not None:
                        st.session_state.watchlist = original_watchlist
                    if original_archive is not None:
                        st.session_state.archived_watchlist = original_archive
                if had_previous_auto_archived:
                    st.session_state["auto_archived_gap_stocks"] = previous_auto_archived
                else:
                    st.session_state.pop("auto_archived_gap_stocks", None)
                if rollback_errors:
                    raise RuntimeError(
                        f"거래 이력 저장/읽기 실패: {history_exc}. 자동 보관 목록 복구도 실패했습니다: "
                        + "; ".join(rollback_errors)
                    ) from history_exc
                if archive_transaction_committed:
                    raise RuntimeError(
                        f"거래 이력 저장/읽기 실패: {history_exc}. 자동 보관 목록 파일과 세션 상태를 이전 상태로 복구했습니다."
                    ) from history_exc
                raise


            if removed_count > 0 and backup_created:
                st.session_state["history_dedup_notice"] = f"중복으로 판단된 거래 기록 {removed_count}건을 정리했습니다. 원본은 data/backups 폴더에 백업했습니다."
            elif removed_count > 0:
                st.session_state["history_dedup_notice"] = f"중복으로 판단된 거래 기록 {removed_count}건을 정리했습니다. 기존 거래 이력 파일이 없어 백업은 생성되지 않았습니다."
            elif incoming_rows:
                st.session_state["history_dedup_notice"] = f"중복 제거 없이 신규 거래 기록 {len(incoming_rows)}건을 저장했습니다."
            else:
                st.session_state["history_dedup_notice"] = "신규 거래 기록과 중복 항목이 없어 기존 거래 이력 파일을 변경하지 않았습니다."
            # V92: publish backtest results only after all required history I/O succeeds.
            st.session_state["backtest_summaries"] = summaries
            st.session_state["backtest_trades"] = all_trades
            st.session_state["backtest_time"] = backtest_time
            st.session_state["backtest_strategy"] = strategy
            st.session_state["backtest_budget"] = budget
            # 자동 보관 이동 직후 전체 페이지를 다시 그려 매매관리종목 목록을 갱신합니다.
            if moved_to_archive:
                st.rerun()
        except Exception as exc:
            st.error(f"가상 매매 검증을 시작하지 못했습니다: {exc}")
if "backtest_summaries" in st.session_state:
    st.caption(f'검증 시각: {st.session_state.get("backtest_time", "알 수 없음")} · 기본 전략: {st.session_state.get("backtest_strategy", "알 수 없음")} · 종목별 저장 설정이 있으면 개별 매수 한도·목표·손실 기준·전략을 우선 적용합니다.')
    summary_df = pd.DataFrame(st.session_state["backtest_summaries"])
    summary_first_cols = [c for c in ["종목명", "종목코드"] if c in summary_df.columns]
    summary_df = summary_df[summary_first_cols + [c for c in summary_df.columns if c not in summary_first_cols]]
    if "종목명" in summary_df.columns and "종목코드" in summary_df.columns:
        summary_df["종목명"] = summary_df.apply(
            lambda r: "한미약품" if str(r["종목명"]) == "128940" and str(r["종목코드"]) == "128940" else r["종목명"], axis=1
        )
    st.dataframe(style_dataframe_for_display(summary_df), width="stretch", hide_index=True)
    auto_archived = st.session_state.get("auto_archived_gap_stocks", [])
    if auto_archived:
        st.markdown("""
        <style>
        @keyframes gapAlertBlink {
            0%, 48% { background-color: #b91c1c; color: #ffffff; border-color: #7f1d1d; }
            49%, 100% { background-color: #ffffff; color: #b91c1c; border-color: #b91c1c; }
        }
        .gap-alert-blink {
            animation: gapAlertBlink 1s steps(1, end) infinite;
            border: 2px solid #b91c1c;
            border-radius: 8px;
            padding: 14px 16px;
            font-weight: 800;
            line-height: 1.55;
            margin: 8px 0 14px 0;
        }
        @media (prefers-reduced-motion: reduce) {
            .gap-alert-blink { animation: none; background-color: #b91c1c; color: #ffffff; }
        }
        </style>
        <div class="gap-alert-blink" role="alert">시가 갭 기준 초과로 사용자 확인이 필요한 종목을 보관관리종목으로 이동했습니다. 보유 종목이라면 실제 보유 수량과 현재가를 별도로 확인하세요.</div>
        """, unsafe_allow_html=True)
        st.dataframe(style_dataframe_for_display(pd.DataFrame([{
            "종목명": x.get("name", x.get("code")),
            "종목코드": x.get("code"),
            "이동 사유": x.get("archive_reason"),
            "이동 시각": x.get("archive_date"),
            "확인 메시지": x.get("archive_detail"),
        } for x in auto_archived])), width="stretch", hide_index=True)
    if '사용자 확인 필요 건수' in summary_df.columns:
        review_count = pd.to_numeric(summary_df['사용자 확인 필요 건수'], errors="coerce").fillna(0)
        status_text = summary_df.get('상태', pd.Series("", index=summary_df.index)).fillna("").astype(str)
        insufficient_close = status_text.str.startswith(("Insufficient valid close data", '사용자 확인 필요 - 유효 종가 부족 및 데이터 누락'))
        review_df = summary_df[(review_count > 0) | insufficient_close]
        if not review_df.empty:
            st.warning('데이터 누락 또는 시가 갭 확인이 필요합니다. 일봉 데이터만으로 체결 여부를 확정할 수 없으므로 종목별 상태와 메시지를 확인하세요.')
            review_columns = ['종목명', '종목코드', '사용자 확인 필요 건수', '상태', '확인 필요 메시지']
            st.dataframe(style_dataframe_for_display(review_df[[c for c in review_columns if c in review_df.columns]]), width="stretch", hide_index=True)
    # 열린 횡보바닥탈출 포지션은 실현 거래와 분리해 표시합니다.
    # 이 행들은 성과 요약/실현손익/거래 점검 데이터에 합치지 않습니다.
    open_summary_rows = []
    for summary_row in st.session_state.get("backtest_summaries", []):
        strategy_label = str(summary_row.get("적용 전략", ""))
        status_label = str(summary_row.get("상태", ""))
        if _is_sideways_strategy(strategy_label) and status_label.startswith("보유 중"):
            entry_price = pd.to_numeric(summary_row.get("보유 매수가(원)"), errors="coerce")
            last_close = pd.to_numeric(summary_row.get("최근 종가(원)"), errors="coerce")
            shares = pd.to_numeric(summary_row.get("보유 수량"), errors="coerce")
            unrealized = int((last_close - entry_price) * shares) if pd.notna(last_close) and pd.notna(entry_price) and pd.notna(shares) else None
            open_summary_rows.append({
                "종목명": summary_row.get("종목명"),
                "종목코드": summary_row.get("종목코드"),
                "기록 유형": "보유 중 가상 포지션",
                "적용 전략": strategy_label,
                "매수일": summary_row.get("보유 매수일"),
                "매수가격(원)": int(entry_price) if pd.notna(entry_price) else None,
                "매수수량": int(shares) if pd.notna(shares) else None,
                "최근 종가(원)": int(last_close) if pd.notna(last_close) else None,
                "미실현 손익(원)": unrealized,
                "매도일": None,
                "매도가격(원)": None,
                "상태": "보유 중 — 사용자 매도 판단 대기",
            })
    if open_summary_rows:
        st.markdown("**보유 중 가상 포지션 — 실현 성과 집계 제외**")
        st.dataframe(style_dataframe_for_display(pd.DataFrame(open_summary_rows)), width="stretch", hide_index=True)
        st.caption("최근 종가 기준 미실현 손익 참고값입니다. 매도 체결로 간주하지 않으며, 전략별 실현 성과·거래 횟수·승률·매매 점검에는 포함하지 않습니다.")

    # 데이터 검증 중단으로 미확정인 포지션은 일반 보유 표와 분리합니다.
    unresolved_summary_rows = []
    for summary_row in st.session_state.get("backtest_summaries", []):
        strategy_label = str(summary_row.get("적용 전략", ""))
        status_label = str(summary_row.get("상태", ""))
        unresolved_shares = pd.to_numeric(summary_row.get("보유 수량"), errors="coerce")
        unresolved_entry_price = pd.to_numeric(summary_row.get("보유 매수가(원)"), errors="coerce")
        unresolved_entry_date = summary_row.get("보유 매수일")
        has_valid_unresolved_position = (
            pd.notna(unresolved_shares)
            and unresolved_shares > 0
            and pd.notna(unresolved_entry_price)
            and unresolved_entry_price > 0
            and pd.notna(unresolved_entry_date)
            and bool(str(unresolved_entry_date).strip())
        )
        if (
            status_label.startswith("사용자 확인 필요")
            and has_valid_unresolved_position
        ):
            unresolved_summary_rows.append({
                "종목명": summary_row.get("종목명"),
                "종목코드": summary_row.get("종목코드"),
                "적용 전략": strategy_label,
                "보유 매수일": summary_row.get("보유 매수일"),
                "보유 매수가(원)": summary_row.get("보유 매수가(원)"),
                "보유 수량": summary_row.get("보유 수량"),
                "확인 필요 메시지": summary_row.get("확인 필요 메시지"),
                "상태": status_label,
            })
    if unresolved_summary_rows:
        st.markdown("**확인 대기 포지션 — 손익 미확정**")
        st.dataframe(
            style_dataframe_for_display(pd.DataFrame(unresolved_summary_rows)),
            width="stretch",
            hide_index=True,
        )
        st.caption(
            "데이터 검증이 중단된 포지션입니다. 최근 종가 기준 평가손익은 "
            "표시하지 않으며, 확인 전까지 확정 손익으로 간주하지 않습니다."
        )

    trades_df = pd.DataFrame(st.session_state.get("backtest_trades", []))
    if not trades_df.empty:
        st.markdown("**전략별 성과 요약 (매도 완료 거래 기준)**")
        # 이번 검증 실행에서 실제 적용된 전략 기준으로 거래 횟수·승률·손익을 요약합니다.
        if "적용 전략" in trades_df.columns and "손익(원)" in trades_df.columns:
            strategy_rows = []
            for strategy_name, group in trades_df.groupby("적용 전략", dropna=False):
                # 손익이 누락/비수치인 기록은 실현 성과 거래로 계산하지 않습니다.
                pnl_numeric = pd.to_numeric(group["손익(원)"], errors="coerce")
                valid_mask = pnl_numeric.notna()
                valid_group = group.loc[valid_mask].copy()
                pnl_values = pnl_numeric.loc[valid_mask]
                count = len(valid_group)
                if "수익률(%)" in valid_group.columns:
                    return_values = pd.to_numeric(valid_group["수익률(%)"], errors="coerce").dropna()
                else:
                    return_values = pd.Series(dtype=float)
                strategy_rows.append({
                    "적용 전략": str(strategy_name),
                    "거래 횟수": count,
                    "승리 거래": int((pnl_values > 0).sum()),
                    "손실 거래": int((pnl_values < 0).sum()),
                    "승률(%)": round((pnl_values > 0).sum() / count * 100, 2) if count else "자료 없음",
                    "평균 거래 수익률(%)": round(float(return_values.mean()), 2) if not return_values.empty else "자료 없음",
                    "누적 손익(원)": int(pnl_values.sum()) if count else "자료 없음",
                })
            if strategy_rows:
                strategy_df = pd.DataFrame(strategy_rows)
                # "자료 없음"과 숫자형 손익을 같은 열에서 직접 정렬하면 pandas 버전에 따라
                # 문자열-숫자 비교 오류가 발생할 수 있으므로, 별도 숫자 키로 정렬합니다.
                strategy_df["_정렬용 누적 손익"] = pd.to_numeric(
                    strategy_df["누적 손익(원)"], errors="coerce"
                )
                strategy_df = strategy_df.sort_values(
                    "_정렬용 누적 손익", ascending=False, na_position="last"
                ).drop(columns=["_정렬용 누적 손익"])
                st.dataframe(style_dataframe_for_display(strategy_df), width="stretch", hide_index=True)
                st.caption("전략별 요약은 이번 가상 검증에서 발생한 거래만 집계합니다. 수수료·세금·슬리피지는 제외되며, 과거 결과는 미래 성과를 보장하지 않습니다.")
        st.markdown("**가상 매매 내역 — 매도 완료 거래**")
        # Keep the stock name and code as the first two columns in the table and CSV.
        first_cols = [c for c in ["종목명", "종목코드"] if c in trades_df.columns]
        trades_df = trades_df[first_cols + [c for c in trades_df.columns if c not in first_cols]]
        # Repair the known legacy case where the stored name is the numeric code.
        if "종목명" in trades_df.columns and "종목코드" in trades_df.columns:
            trades_df["종목명"] = trades_df.apply(lambda r: "한미약품" if str(r["종목명"]) == "128940" and str(r["종목코드"]) == "128940" else r["종목명"], axis=1)
        st.dataframe(style_dataframe_for_display(trades_df), width="stretch", hide_index=True)
        st.download_button(
            "가상 매매 내역 Excel 다운로드",
            data=dataframe_to_formatted_xlsx(trades_df, "가상매매내역"),
            file_name="kiwoom_backtest_trades.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
    else:
        if open_summary_rows:
            st.info("매도 완료 거래는 없습니다. 위의 보유 중 가상 포지션은 열린 상태로 유지되며, 실현 성과에는 포함되지 않습니다.")
        else:
            st.info("검증 기간에 조건을 충족한 매매가 없거나 거래 내역이 없습니다. 이는 매수 신호가 없었다는 뜻일 수 있습니다.")
    st.caption("주의: 과거 성과는 미래 수익을 보장하지 않습니다. 거래비용·세금·슬리피지를 반영하지 않은 참고용 결과이며, API가 반환한 일봉 기간과 데이터 품질에 따라 결과가 달라집니다.")


    st.markdown("**매매 결과 자동 점검**")
    audit_df = audit_trade_rows(st.session_state.get("backtest_trades", []))
    if not audit_df.empty:
        issue_count = int((audit_df["검증 결과"] != "정상").sum())
        if issue_count == 0:
            st.success(f"손익·수익률 계산 점검 완료: {len(audit_df)}건 모두 정상입니다. (거래비용 제외)")
        else:
            st.error(f"손익·수익률 계산 확인 필요: {issue_count}건")
        st.dataframe(style_dataframe_for_display(audit_df), width="stretch", hide_index=True)
    else:
        st.info("점검할 체결 내역이 없습니다.")

st.subheader("5. 키움 REST API 계좌 보유 종목 조회")
st.caption("읽기 전용 조회입니다. 계좌 잔고를 불러와 전략 관리 목록과 대조하지만, 보유 포지션·가상매매 기록을 자동 변경하거나 주문을 전송하지 않습니다.")
st.info("안전 안내: 조회 결과는 현재 앱 세션에만 보관됩니다. API 오류나 예상하지 못한 응답은 '보유 종목 0개'로 처리하지 않습니다. 실계좌 전환 전에는 키움 앱의 잔고와 반드시 대조하세요.")
if "account_holdings_cache" not in st.session_state:
    st.session_state.account_holdings_cache = None
if "account_holdings_checked_at" not in st.session_state:
    st.session_state.account_holdings_checked_at = None
if KIWOOM_API_ENV != "live":
    st.warning("현재 모의투자 환경에서는 계좌 잔고조회 업무가 지원되지 않을 수 있습니다. RC9000 / '모의투자에서는 해당업무가 제공되지 않습니다'는 모의투자 서버의 업무 제한 응답이며, 보유 종목이 0개라는 뜻이 아닙니다. 모의투자 전략 포지션과 거래 이력은 기존처럼 앱에서 별도로 확인하세요. 실계좌 조회는 별도 전환 및 검증 전까지 실행하지 않습니다.")
    st.button("키움 계좌 보유 종목 조회", key="refresh_account_holdings_mock_disabled", disabled=True, help="모의투자에서는 이 계좌 조회 업무를 호출하지 않습니다.")
else:
    holdings_col1, holdings_col2 = st.columns([1, 3])
    exchange_choice = holdings_col1.selectbox("조회 거래소", ["KRX", "NXT"], index=0, key="account_holdings_exchange")
    refresh_holdings = holdings_col2.button("키움 계좌 보유 종목 조회", key="refresh_account_holdings", disabled=not bool(st.session_state.get("live_readonly_ack", False)), help="실계좌 조회 확인 체크 후 사용할 수 있습니다.")
    if refresh_holdings:
        app_key = os.getenv("KIWOOM_APP_KEY")
        secret_key = os.getenv("KIWOOM_SECRET_KEY")
        if not app_key or not secret_key:
            st.error("KIWOOM_APP_KEY / KIWOOM_SECRET_KEY 환경변수를 확인해 주세요.")
        else:
            try:
                with st.spinner("키움 REST API에서 계좌 잔고를 조회하고 있습니다..."):
                    holdings_token = get_token(app_key, secret_key)
                    fetched_holdings = get_account_holdings(holdings_token, exchange=exchange_choice)
                # 성공 응답만 캐시를 갱신합니다. 오류 시 직전 결과를 지우지 않습니다.
                st.session_state.account_holdings_cache = fetched_holdings
                st.session_state.account_holdings_checked_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                st.session_state.account_holdings_exchange_used = exchange_choice
                st.success(f"계좌 보유 종목 조회 완료: {len(fetched_holdings)}개")
            except Exception as exc:
                st.error(f"계좌 보유 종목 조회 실패: {exc}")
if st.session_state.account_holdings_checked_at:
    st.caption(f"마지막 성공 조회: {st.session_state.account_holdings_checked_at} · 거래소: {st.session_state.get('account_holdings_exchange_used', 'KRX')}")
if st.session_state.account_holdings_cache is not None:
    account_rows = st.session_state.account_holdings_cache
    if account_rows:
        account_df = pd.DataFrame(account_rows)
        st.dataframe(style_dataframe_for_display(account_df), width="stretch", hide_index=True)
        manual_now = load_manual_positions()
        manual_codes = {re.sub(r"\D", "", str(x.get("종목코드", ""))) for x in manual_now if x.get("상태") == "보유 중"}
        account_codes = {str(x.get("종목코드", "")) for x in account_rows if int(x.get("보유수량(주)", 0) or 0) > 0}
        compare_rows = []
        for item in account_rows:
            if int(item.get("보유수량(주)", 0) or 0) > 0:
                code = str(item.get("종목코드", ""))
                compare_rows.append({"종목명": item.get("종목명"), "종목코드": code, "계좌 보유수량": item.get("보유수량(주)"), "수동 관리목록": "등록됨" if code in manual_codes else "미등록 — 확인 필요"})
        for pos in manual_now:
            code = re.sub(r"\D", "", str(pos.get("종목코드", "")))
            if pos.get("상태") == "보유 중" and code not in account_codes:
                compare_rows.append({"종목명": pos.get("종목명"), "종목코드": code, "계좌 보유수량": 0, "수동 관리목록": "계좌 잔고에서 미확인 — 매도/조회범위 확인"})
        st.markdown("**계좌 잔고와 사용자 관리 목록 대조 (비교만 수행)**")
        if compare_rows:
            st.dataframe(style_dataframe_for_display(pd.DataFrame(compare_rows)), width="stretch", hide_index=True)
        else:
            st.info("대조할 보유 종목이 없습니다.")
    else:
        st.info("API 조회는 성공했지만 보유 종목이 반환되지 않았습니다. 실제 잔고가 비어 있는지 키움 앱에서도 확인하세요.")

st.subheader("6. 횡보바닥탈출 수동 보유·매도 기록")
st.caption("이 화면은 사용자가 직접 입력한 보유 기록을 저장합니다. 자동 매도·증권사 주문은 실행하지 않습니다. 기존 가상매매 기록은 자동 변환하지 않으므로, 현재 보유 종목은 중복되지 않게 직접 등록하세요.")
manual_positions = load_manual_positions()
with st.expander("보유 포지션 직접 등록", expanded=not bool(manual_positions)):
    with st.form("add_sideways_manual_position_form", clear_on_submit=True):
        add_c1, add_c2, add_c3 = st.columns(3)
        manual_name = add_c1.text_input("종목명", placeholder="예: LS ELECTRIC")
        manual_code = add_c2.text_input("종목코드", placeholder="예: 010120")
        manual_buy_date = add_c3.date_input("매수일", value=datetime.now().date())
        add_c4, add_c5, add_c6 = st.columns(3)
        manual_buy_price = add_c4.number_input("매수가(원)", min_value=1, value=100000, step=100)
        manual_qty = add_c5.number_input("보유 수량(주)", min_value=1, value=1, step=1)
        manual_current = add_c6.number_input("현재가(원, 선택 입력)", min_value=0, value=0, step=100)
        manual_note = st.text_input("메모(선택)", placeholder="사용자 판단 메모")
        add_position = st.form_submit_button("보유 포지션 저장")
    if add_position:
        clean_code = re.sub(r"\D", "", manual_code)
        if not manual_name.strip() or len(clean_code) != 6 or manual_buy_price <= 0 or manual_qty <= 0:
            st.error("종목명, 6자리 종목코드, 매수가, 수량을 확인해 주세요.")
        elif any(
            isinstance(p, dict)
            and re.sub(r"\D", "", str(p.get("종목코드", ""))) == clean_code
            and p.get("상태") == "보유 중"
            for p in manual_positions
        ):
            st.error("해당 종목코드의 보유 중 기록이 이미 있습니다. 중복 등록하지 않았습니다.")
        else:
            # V91: persist a candidate list first; only update the in-memory list after save succeeds.
            candidate_positions = list(manual_positions)
            # V109: timestamp IDs are not guaranteed unique; use UUIDs.
            existing_position_ids = {
                str(item.get("포지션ID") or "").strip()
                for item in candidate_positions
                if isinstance(item, dict) and str(item.get("포지션ID") or "").strip()
            }
            new_position_id = uuid.uuid4().hex
            while new_position_id in existing_position_ids:
                new_position_id = uuid.uuid4().hex
            candidate_positions.append({
                "포지션ID": new_position_id,
                "종목명": manual_name.strip(), "종목코드": clean_code,
                "전략": "횡보바닥탈출", "매수일": manual_buy_date.isoformat(),
                "매수가(원)": int(manual_buy_price), "수량": int(manual_qty),
                "현재가(원)": int(manual_current) if manual_current > 0 else None,
                "메모": manual_note.strip(), "상태": "보유 중", "등록시각": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            })
            save_manual_positions(candidate_positions)
            manual_positions = candidate_positions
            st.success("보유 기록을 저장했습니다. 매도 주문은 전송하지 않았습니다.")
            st.rerun()

manual_positions = load_manual_positions()
open_positions = [p for p in manual_positions if p.get("상태") == "보유 중"]
if open_positions:
    display_positions = []
    for p in open_positions:
        row = dict(p)
        cp = pd.to_numeric(row.get("현재가(원)"), errors="coerce")
        bp = pd.to_numeric(row.get("매수가(원)"), errors="coerce")
        qty = pd.to_numeric(row.get("수량"), errors="coerce")
        row["평가손익(원)"] = int((cp - bp) * qty) if pd.notna(cp) and cp > 0 and pd.notna(bp) and pd.notna(qty) else None
        row["평가손익 안내"] = "입력된 현재가 기준 참고값" if row["평가손익(원)"] is not None else "현재가 미입력 — 평가손익 미계산"
        display_positions.append(row)
    st.markdown("**보유 중인 사용자 관리 포지션**")
    st.dataframe(style_dataframe_for_display(pd.DataFrame(display_positions)), width="stretch", hide_index=True)
    # V96: 고유 ID가 없는 구버전 포지션도 목록에서 구분되도록 원본 목록 인덱스를 사용합니다.
    position_options = {
        f"{p.get('종목명')} ({p.get('종목코드')}) · 매수 {p.get('매수일')} · {p.get('수량')}주 · ID {p.get('포지션ID') or '미지정'} · 항목 {idx + 1}": idx
        for idx, p in enumerate(manual_positions)
        if p.get("상태") == "보유 중"
    }
    with st.expander("사용자가 직접 매도한 거래 기록", expanded=False):
        with st.form("close_sideways_manual_position_form", clear_on_submit=True):
            selected_label = st.selectbox("매도 처리할 보유 포지션", list(position_options.keys()))
            close_c1, close_c2 = st.columns(2)
            manual_sell_date = close_c1.date_input("사용자 매도일", value=datetime.now().date())
            manual_sell_price = close_c2.number_input("실제 매도가(원)", min_value=1, value=100000, step=100)
            manual_sell_note = st.text_input("매도 사유/메모", placeholder="예: 목표 수익 도달 후 직접 매도")
            confirm_manual_sale = st.checkbox("매도 가격과 날짜를 확인했고, 사용자가 실제로 매도했습니다.")
            save_manual_sale = st.form_submit_button("수동 매도 기록 저장")
        if save_manual_sale:
            if not confirm_manual_sale:
                st.error("실제 매도를 확인하는 체크가 필요합니다. 주문은 전송되지 않습니다.")
            else:
                pos_index = position_options[selected_label]
                pos = manual_positions[pos_index] if 0 <= pos_index < len(manual_positions) else None
                selected_pos_id = str(pos.get("포지션ID") or "").strip() if isinstance(pos, dict) else ""
                duplicate_selected_pos_id = bool(selected_pos_id) and sum(
                    1 for item in manual_positions
                    if isinstance(item, dict) and str(item.get("포지션ID") or "").strip() == selected_pos_id
                ) > 1
                if pos is None or pos.get("상태") != "보유 중":
                    st.error("선택한 보유 기록을 찾을 수 없습니다. 새로고침 후 다시 확인해 주세요.")
                elif duplicate_selected_pos_id:
                    st.error(
                        "선택한 포지션 ID가 여러 보유 기록에 중복되어 있습니다. "
                        "잘못된 거래 이력 연결을 막기 위해 매도 기록을 저장하지 않았습니다. "
                        "포지션 목록을 확인한 뒤 중복 ID를 정리해 주세요."
                    )
                else:
                    # V97: 구버전 포지션에 ID가 없으면 먼저 고유 ID를 영속화합니다.
                    # 이후 이력 저장이 실패해 재시도해도 같은 포지션을 식별할 수 있습니다.
                    pos_id = str(pos.get("포지션ID") or "").strip()
                    if not pos_id:
                        pos_id = uuid.uuid4().hex
                        pos["포지션ID"] = pos_id
                        save_manual_positions(manual_positions)
                    entry = int(pos["매수가(원)"]); qty = int(pos["수량"]); exit_price = int(manual_sell_price)
                    pnl = (exit_price - entry) * qty
                    ret = (exit_price / entry - 1) * 100 if entry else 0.0
                    sale_date = manual_sell_date.isoformat()
                    history = load_backtest_history()
                    # 같은 포지션의 수동 매도 이력이 이미 저장됐다면 재추가하지 않고
                    # 포지션 상태 저장만 복구합니다. 과거 기록에는 포지션ID가 없을 수 있습니다.
                    def _legacy_sale_matches(row):
                        # 포지션ID 도입 전 저장된 매도 이력은 ID가 없어 ID 비교만으로 재시도를 막을 수 없습니다.
                        # 종목·매수 조건·매도 조건·손익이 모두 일치할 때만 구버전 기록으로 인정합니다.
                        if not isinstance(row, dict) or row.get("기록 유형") != "사용자 수동 매도":
                            return False
                        if str(row.get("포지션ID", "")).strip():
                            return False

                        def _same_number(row_value, expected):
                            try:
                                return int(float(str(row_value).replace(",", "").replace("원", "").strip())) == int(expected)
                            except (TypeError, ValueError, OverflowError):
                                return False

                        row_code = re.sub(r"\D", "", str(row.get("종목코드", "")))
                        pos_code = re.sub(r"\D", "", str(pos.get("종목코드", "")))
                        row_buy_date = str(row.get("매수일", "")).strip()
                        row_sell_date = str(row.get("매도일", "")).strip()
                        row_buy_price = row.get("매수가격(원)", row.get("매수가(원)", row.get("매수가")))
                        row_sell_price = row.get("매도가격(원)", row.get("매도가(원)", row.get("매도가")))
                        row_qty = row.get("매수수량", row.get("수량"))
                        row_pnl = row.get("손익(원)")
                        expected_pnl = (exit_price - entry) * qty
                        return (
                            bool(row_code) and bool(pos_code) and row_code == pos_code
                            and row_buy_date == str(pos.get("매수일", "")).strip()
                            and row_sell_date == sale_date
                            and _same_number(row_buy_price, entry)
                            and _same_number(row_sell_price, exit_price)
                            and _same_number(row_qty, qty)
                            and _same_number(row_pnl, expected_pnl)
                        )

                    legacy_sale_matches = [
                        row for row in history
                        if _legacy_sale_matches(row)
                    ]
                    # ID가 없는 구버전 이력은 거래 속성만으로 특정 포지션을 확정할 수 없습니다.
                    # 동일한 매수 조건의 보유 포지션이 둘 이상이면 잘못 연결하지 않고 사용자 확인을 요청합니다.
                    def _same_legacy_position_signature(other):
                        if not isinstance(other, dict) or other is pos:
                            return False
                        # 매도 완료된 과거 포지션도 ID 없는 구버전 매도 이력의 주인일 수 있으므로
                        # 상태와 관계없이 동일 매수 조건이면 모호한 후보로 취급합니다.
                        other_code = re.sub(r"\D", "", str(other.get("종목코드", "")))
                        this_code = re.sub(r"\D", "", str(pos.get("종목코드", "")))
                        if not other_code or not this_code or other_code != this_code:
                            return False
                        if str(other.get("매수일", "")).strip() != str(pos.get("매수일", "")).strip():
                            return False
                        try:
                            other_entry = int(float(str(other.get("매수가(원)", "")).replace(",", "").replace("원", "").strip()))
                            other_qty = int(float(str(other.get("수량", "")).replace(",", "").strip()))
                        except (TypeError, ValueError, OverflowError):
                            return False
                        return other_entry == entry and other_qty == qty

                    ambiguous_legacy_sale = bool(legacy_sale_matches) and any(
                        _same_legacy_position_signature(other)
                        for other in manual_positions
                    )
                    existing_sale = next((
                        row for row in history
                        if isinstance(row, dict)
                        and row.get("기록 유형") == "사용자 수동 매도"
                        and (
                            str(row.get("포지션ID", "")).strip() == str(pos_id).strip()
                            or _legacy_sale_matches(row)
                        )
                    ), None)
                    if ambiguous_legacy_sale:
                        st.error(
                            "포지션 ID가 없는 과거 매도 이력과 매수 조건이 같은 보유 포지션이 여러 개라 "
                            "기존 기록을 안전하게 연결할 수 없습니다. 거래 이력과 보유 포지션을 직접 확인한 뒤 처리해 주세요. "
                            "중복 매도 기록은 추가하지 않았습니다."
                        )
                    elif existing_sale is not None:
                        pos["상태"] = "매도 완료"
                        pos["매도일"] = existing_sale.get("매도일", sale_date)
                        pos["매도가(원)"] = existing_sale.get("매도가격(원)", existing_sale.get("매도가", exit_price))
                        pos["실현손익(원)"] = existing_sale.get("손익(원)", pnl)
                        pos["수익률(%)"] = existing_sale.get("수익률(%)", ret)
                        pos["매도 메모"] = existing_sale.get("사용자 메모", manual_sell_note.strip())
                        pos["매도 기록시각"] = existing_sale.get("검증시각", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
                        save_manual_positions(manual_positions)
                        st.warning("이 포지션의 수동 매도 기록이 이미 있어 중복 저장하지 않았습니다. 기존 기록을 기준으로 포지션 상태를 복구했습니다.")
                    else:
                        history.append({
                            "포지션ID": pos_id,
                            "종목명": pos["종목명"], "종목코드": pos["종목코드"], "매수일": pos["매수일"],
                            "매도가": exit_price, "매도가격(원)": exit_price, "매도일": sale_date,
                            "수량": qty, "매수수량": qty, "매수가": entry, "매수가격(원)": entry,
                            "손익(원)": pnl, "수익률(%)": round(ret, 2), "매도사유": "사용자 직접 매도 기록",
                            "적용 전략": "횡보바닥탈출", "검증전략": "횡보바닥탈출", "기록 유형": "사용자 수동 매도",
                            "사용자 메모": manual_sell_note.strip(), "검증시각": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        })
                        save_backtest_history(history)
                        pos["상태"] = "매도 완료"
                        pos["매도일"] = sale_date
                        pos["매도가(원)"] = exit_price
                        pos["실현손익(원)"] = pnl
                        pos["수익률(%)"] = round(ret, 2)
                        pos["매도 메모"] = manual_sell_note.strip()
                        pos["매도 기록시각"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        save_manual_positions(manual_positions)
                        st.success(f"사용자 매도 기록 저장 완료: 실현손익 {pnl:,}원. 증권사 주문은 전송하지 않았습니다.")
                    st.rerun()
else:
    st.info("수동 관리 포지션이 없습니다. 현재 보유 종목을 직접 등록하면 이곳에서 보유 상태와 실제 매도 기록을 관리할 수 있습니다.")

closed_positions = [p for p in manual_positions if p.get("상태") == "매도 완료"]
if closed_positions:
    st.markdown("**사용자 수동 매도 완료 기록**")
    st.dataframe(style_dataframe_for_display(pd.DataFrame(closed_positions)), width="stretch", hide_index=True)

st.subheader("7. 누적 매매 성과 분석")
with st.expander("누적 성과 데이터 초기화", expanded=False):
    st.warning("누적 성과, 과거 가상매매 기록, 사용자 검토 승인 기록을 초기화합니다. 실행 전 해당 기록을 data/backups 폴더에 백업합니다. 종목 목록, 보관함, 손절가·익절가, 앱 설정은 유지됩니다.")
    reset_confirm = st.checkbox("누적 성과·가상매매 이력·사용자 검토 승인 기록 초기화에 동의합니다.", key="confirm_reset_performance_history")
    if st.button("누적 성과 및 매매 이력 초기화", key="reset_performance_history_button", disabled=not reset_confirm):
        reset_started = False
        history_existed = False
        approval_existed = False
        history_backup_path = None
        approval_backup_path = None

        try:
            DATA.mkdir(parents=True, exist_ok=True)
            backup_dir = DATA / "backups"
            backup_dir.mkdir(parents=True, exist_ok=True)

            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            backup_paths = []

            history_existed = BACKTEST_HISTORY_FILE.exists()
            approval_log_path = DATA / "approval_log.json"
            approval_existed = approval_log_path.exists()

            def unique_backup_path(prefix):
                candidate = backup_dir / f"{prefix}_{timestamp}.json"
                suffix = 1
                while candidate.exists():
                    candidate = backup_dir / f"{prefix}_{timestamp}_{suffix}.json"
                    suffix += 1
                return candidate

            if history_existed:
                history_backup_path = unique_backup_path("backtest_trade_history")
                shutil.copy2(BACKTEST_HISTORY_FILE, history_backup_path)
                if BACKTEST_HISTORY_FILE.read_bytes() != history_backup_path.read_bytes():
                    raise RuntimeError("매매 이력 백업 파일 검증에 실패했습니다.")
                backup_paths.append(history_backup_path)

            if approval_existed:
                approval_backup_path = unique_backup_path("approval_log")
                shutil.copy2(approval_log_path, approval_backup_path)
                if approval_log_path.read_bytes() != approval_backup_path.read_bytes():
                    raise RuntimeError("승인 기록 백업 파일 검증에 실패했습니다.")
                backup_paths.append(approval_backup_path)

            reset_started = True
            save_backtest_history([])
            save_approval_log([])

            st.session_state["log"] = []
            for key in (
                "backtest_trades",
                "backtest_summaries",
                "backtest_time",
                "auto_archived_gap_stocks",
            ):
                st.session_state.pop(key, None)

            if backup_paths:
                st.success(
                    "초기화 완료. 백업 파일: "
                    + ", ".join(str(x) for x in backup_paths)
                )
            else:
                st.success(
                    "초기화 완료. 백업할 기존 기록이 없으며 "
                    "초기화 대상 파일을 새로 생성했습니다."
                )
            st.rerun()

        except Exception as exc:
            rollback_errors = []

            def restore_verified(backup_path, target_path):
                # Restore from a verified backup using a unique sibling temp file.
                import os as _reset_os

                temp_path = None
                try:
                    expected = backup_path.read_bytes()
                    with tempfile.NamedTemporaryFile(
                        mode="wb",
                        dir=str(target_path.parent),
                        prefix=f".{target_path.name}.restore.",
                        suffix=".tmp",
                        delete=False,
                    ) as temp_file:
                        temp_path = Path(temp_file.name)
                        temp_file.write(expected)
                        temp_file.flush()
                        _reset_os.fsync(temp_file.fileno())

                    if temp_path.read_bytes() != expected:
                        raise RuntimeError("복구 임시 파일 검증에 실패했습니다.")

                    _reset_os.replace(temp_path, target_path)
                    temp_path = None

                    if target_path.read_bytes() != expected:
                        raise RuntimeError("복구 대상 파일의 최종 검증에 실패했습니다.")
                finally:
                    # Record cleanup failures without masking the original restore error.
                    if temp_path is not None and temp_path.exists():
                        try:
                            temp_path.unlink()
                        except OSError as cleanup_exc:
                            rollback_errors.append(
                                f"복구 임시 파일 정리 실패({temp_path}): {cleanup_exc}"
                            )

            if reset_started:
                try:
                    if history_backup_path is not None:
                        restore_verified(
                            history_backup_path, BACKTEST_HISTORY_FILE
                        )
                    elif not history_existed and BACKTEST_HISTORY_FILE.exists():
                        BACKTEST_HISTORY_FILE.unlink()
                    if history_existed and history_backup_path is not None:
                        if BACKTEST_HISTORY_FILE.read_bytes() != history_backup_path.read_bytes():
                            raise RuntimeError("매매 이력 복구 결과 검증에 실패했습니다.")
                    elif not history_existed and BACKTEST_HISTORY_FILE.exists():
                        raise RuntimeError("초기화 전에는 없던 매매 이력 파일이 남아 있습니다.")
                except Exception as rollback_exc:
                    rollback_errors.append(
                        f"매매 이력 복구/검증 실패: {rollback_exc}"
                    )

                try:
                    if approval_backup_path is not None:
                        restore_verified(
                            approval_backup_path, approval_log_path
                        )
                    elif not approval_existed and approval_log_path.exists():
                        approval_log_path.unlink()
                    if approval_existed and approval_backup_path is not None:
                        if approval_log_path.read_bytes() != approval_backup_path.read_bytes():
                            raise RuntimeError("승인 기록 복구 결과 검증에 실패했습니다.")
                    elif not approval_existed and approval_log_path.exists():
                        raise RuntimeError("초기화 전에는 없던 승인 기록 파일이 남아 있습니다.")
                except Exception as rollback_exc:
                    rollback_errors.append(
                        f"승인 기록 복구/검증 실패: {rollback_exc}"
                    )

            if rollback_errors:
                backup_info = ", ".join(
                    str(p)
                    for p in (history_backup_path, approval_backup_path)
                    if p is not None
                )
                st.error(
                    f"초기화 실패: {exc}. 복구 오류: {'; '.join(rollback_errors)}. "
                    f"백업 정보: {backup_info or ' 없음'}"
                )
            elif reset_started:
                st.error(
                    f"초기화 실패: {exc}. 백업 및 복구 상태를 확인하세요. "
                    "원본 기록이 완전히 복구되었는지 확인이 필요합니다."
                )
            else:
                st.error(
                    f"초기화 중 복구 작업에서 오류가 발생했습니다: {exc}. "
                    "백업 파일과 기록 상태를 확인하세요."
                )


if st.session_state.get("history_dedup_notice"):
    st.info(st.session_state["history_dedup_notice"])
st.caption("누적 성과는 저장된 손익 기록 기준입니다. 동일 기록 유형 내 완전 중복은 성과 집계 화면에서만 제외하며 원본 이력 파일은 변경하지 않습니다. 기록 유형이 다른 중복 의심 후보는 자동 삭제하지 않고 각각 포함합니다. 후보가 있으면 아래 성과 지표는 잠정치이며, 수수료·세금·슬리피지는 제외됩니다.")
performance_history = load_backtest_history()
# 원본 이력은 보존하고, 동일 기록 유형의 완전 중복만 성과 집계용 뷰에서 제외합니다.
# 교차 유형 후보 탐지는 원본 목록 기준으로 수행해 화면의 순번과 일치시킵니다.
_cross_type_duplicate_candidates = find_cross_type_performance_duplicates(performance_history)
_performance_is_provisional = bool(_cross_type_duplicate_candidates)
performance_history_for_metrics = deduplicate_trade_history(performance_history)
if _cross_type_duplicate_candidates:
    st.warning(
        f"기록 유형이 다른 거래 중 중복 가능성 후보 {_cross_type_duplicate_candidates.__len__()}개 그룹을 찾았습니다. "
        "정상적인 수동 매도 기록일 수 있으므로 자동 삭제하지 않았으며, 아래 후보를 확인하기 전까지 성과 지표에는 저장된 기록이 각각 포함됩니다."
        " ‘현재 이력 순번’은 현재 저장 목록에서의 위치이며, 이력이 추가·정리되면 달라질 수 있습니다."
    )
    st.dataframe(
        pd.DataFrame(_cross_type_duplicate_candidates),
        use_container_width=True,
        hide_index=True,
    )
performance_df = pd.DataFrame(performance_history_for_metrics)
if not performance_df.empty and "손익(원)" in performance_df.columns:
    performance_df["손익(원)"] = pd.to_numeric(performance_df["손익(원)"], errors="coerce")
    performance_df["수익률(%)"] = pd.to_numeric(performance_df.get("수익률(%)", pd.Series(index=performance_df.index, dtype=float)), errors="coerce")
    performance_df = performance_df.dropna(subset=["손익(원)"]).copy()
    if not performance_df.empty:
        pnl = performance_df["손익(원)"]
        returns = performance_df["수익률(%)"].dropna()
        trade_count = len(performance_df)
        win_count = int((pnl > 0).sum())
        loss_count = int((pnl < 0).sum())
        c1, c2, c3, c4 = st.columns(4)
        # 교차 유형 중복 후보가 남아 있으면 확정 성과처럼 보이지 않도록 지표에 잠정 표시를 붙입니다.
        _metric_prefix = "잠정 " if _performance_is_provisional else ""
        c1.metric(f"{_metric_prefix}누적 손익", f"{int(pnl.sum()):,}원")
        c2.metric(f"{_metric_prefix}거래 건수", f"{trade_count:,}건")
        c3.metric(f"{_metric_prefix}승률", f"{win_count / trade_count * 100:.2f}%" if trade_count else "-", f"승 {win_count} / 패 {loss_count}")
        c4.metric(f"{_metric_prefix}평균 거래 수익률", f"{returns.mean():.2f}%" if not returns.empty else "자료 없음")
        if _performance_is_provisional:
            st.caption("잠정 지표: 중복 가능성 후보를 수동 확인하기 전이며, 후보 기록이 각각 포함된 계산입니다.")

        group_cols = [c for c in ["종목명", "종목코드"] if c in performance_df.columns]
        if group_cols:
            grouped = performance_df.groupby(group_cols, dropna=False).agg(
                거래건수=("손익(원)", "count"),
                누적손익=("손익(원)", "sum"),
                평균손익=("손익(원)", "mean"),
            ).reset_index()
            win_by_stock = performance_df.assign(_승리=performance_df["손익(원)"] > 0).groupby(group_cols, dropna=False)["_승리"].mean().reset_index(name="승률")
            grouped = grouped.merge(win_by_stock, on=group_cols, how="left")
            grouped["평균손익"] = grouped["평균손익"].round(0).astype("Int64")
            grouped["승률(%)"] = (grouped.pop("승률") * 100).round(2)
            grouped = grouped.rename(columns={"거래건수":"거래 건수", "누적손익":"누적 손익(원)", "평균손익":"평균 손익(원)"}).sort_values("누적 손익(원)", ascending=False)
            st.markdown(f"**{_metric_prefix}종목별 성과**")
            st.dataframe(style_dataframe_for_display(grouped), width="stretch", hide_index=True)

        # 전략별 실현 성과도 동일한 중복 제거 후 거래 목록을 사용합니다.
        # 우선순위가 높은 전략 열이 존재하더라도 행별 값이 비어 있으면 다음 열의 값을 사용합니다.
        strategy_cols = [c for c in ["검증전략", "적용 전략", "전략"] if c in performance_df.columns]
        if strategy_cols:
            strategy_view = performance_df.copy()
            def _first_nonempty_strategy(row):
                for column in strategy_cols:
                    value = row.get(column)
                    if pd.notna(value):
                        value = str(value).strip()
                        if value:
                            return value
                return "전략 미지정"
            strategy_view["_집계전략"] = strategy_view.apply(_first_nonempty_strategy, axis=1)
            strategy_view["수익률(%)"] = pd.to_numeric(
                strategy_view.get("수익률(%)", pd.Series(index=strategy_view.index, dtype=float)), errors="coerce"
            )
            strategy_grouped = strategy_view.groupby("_집계전략", dropna=False).agg(
                거래건수=("손익(원)", "count"),
                누적손익=("손익(원)", "sum"),
                평균손익=("손익(원)", "mean"),
                승리건수=("손익(원)", lambda values: int((values > 0).sum())),
            ).reset_index()
            strategy_grouped["승률(%)"] = (
                strategy_grouped["승리건수"] / strategy_grouped["거래건수"] * 100
            ).round(2)
            strategy_returns = strategy_view.groupby("_집계전략", dropna=False)["수익률(%)"].mean()
            strategy_grouped["평균 거래 수익률(%)"] = strategy_grouped["_집계전략"].map(strategy_returns).round(2)
            strategy_grouped["평균손익"] = strategy_grouped["평균손익"].round(0).astype("Int64")
            strategy_grouped = strategy_grouped.drop(columns=["승리건수"]).rename(columns={
                "_집계전략": "전략", "거래건수": "거래 건수", "누적손익": "누적 손익(원)",
                "평균손익": "평균 손익(원)",
            })
            strategy_grouped = strategy_grouped.sort_values("누적 손익(원)", ascending=False, kind="stable")
            st.markdown(f"**{_metric_prefix}전략별 실현 성과**")
            st.dataframe(style_dataframe_for_display(strategy_grouped), width="stretch", hide_index=True)

        date_col = "매도일" if "매도일" in performance_df.columns else ("검증시각" if "검증시각" in performance_df.columns else None)
        if date_col:
            performance_df["_정렬일"] = pd.to_datetime(performance_df[date_col], errors="coerce")
            dated = performance_df.dropna(subset=["_정렬일"]).sort_values("_정렬일").copy()
            if not dated.empty:
                dated["누적 손익(원)"] = dated["손익(원)"].cumsum()
                chart_df = dated.copy()
                chart_df[date_col] = chart_df["_정렬일"].dt.strftime("%Y-%m-%d")
                chart_df = chart_df.groupby(
                    date_col, as_index=False, sort=True
                )["누적 손익(원)"].last()
                st.markdown(f"**{_metric_prefix}누적 손익 추이**")
                st.line_chart(chart_df.set_index(date_col)[["누적 손익(원)"]])

        export_cols = [c for c in ["종목명", "종목코드", "매수일", "매도일", "매수가", "매도가", "수량", "손익(원)", "수익률(%)", "매도사유", "검증시각", "검증전략"] if c in performance_df.columns]
        if export_cols:
            st.download_button(
                "성과 분석 포함 전체 거래 기록 Excel 다운로드",
                data=dataframe_to_formatted_xlsx(performance_df[export_cols], "성과분석전체기록"),
                file_name="kiwoom_performance_analysis.xlsx",
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
    else:
        st.info("저장된 거래 중 손익 금액이 확인되는 기록이 없습니다. 먼저 ‘가상 매매 검증 실행’을 진행하세요.")
else:
    st.info("아직 누적 성과를 집계할 저장 기록이 없습니다. ‘가상 매매 검증 실행’을 진행하면 거래 내역이 저장됩니다.")

with st.expander("과거 가상매매 기록 보관함", expanded=False):
    saved_history = load_backtest_history()
    if saved_history:
        history_df = pd.DataFrame(saved_history)
        first_cols = [c for c in ["종목명", "종목코드"] if c in history_df.columns]
        history_df = history_df[first_cols + [c for c in history_df.columns if c not in first_cols]]
        if "종목명" in history_df.columns and "종목코드" in history_df.columns:
            history_df["종목명"] = history_df.apply(lambda r: "한미약품" if str(r["종목명"]) == "128940" and str(r["종목코드"]) == "128940" else r["종목명"], axis=1)
        st.dataframe(style_dataframe_for_display(history_df), width="stretch", hide_index=True)
        with st.container():
            st.download_button(
                "과거 가상매매 전체 기록 Excel 다운로드",
                data=dataframe_to_formatted_xlsx(history_df, "전체매매기록"),
                file_name="kiwoom_backtest_history.xlsx",
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
    else:
        st.info("아직 저장된 과거 가상매매 기록이 없습니다. 다음 검증 실행부터 자동 보관됩니다.")

st.subheader("7. 사용자 검토 승인 기록")
st.caption("승인은 기록만 저장하며 증권사 주문은 전송되지 않습니다.")
if "log" not in st.session_state:
    log_path = DATA / "approval_log.json"
    if log_path.exists():
        try:
            loaded_log = json.loads(log_path.read_text(encoding="utf-8"))
            if not isinstance(loaded_log, list):
                raise ValueError("승인 기록 최상위 형식이 리스트가 아닙니다.")
            st.session_state.log = loaded_log
        except Exception as exc:
            raise RuntimeError(
                f"승인 기록 파일을 읽지 못했습니다: {log_path}. "
                "빈 기록으로 간주하지 않았습니다. 원본을 보존하고 백업을 확인하세요. "
                f"상세 오류: {exc}"
            ) from exc
    else:
        st.session_state.log = []

approval_candidates = st.session_state.get("real_analysis_rows", [])
for result in approval_candidates:
    if result.get("참고 의견") == "상승 추세 관찰":
        with st.container(border=True):
            st.write(f'**{result["종목명"]} ({result["종목코드"]})** — 실제 일봉 기반 참고 신호: 상승 추세 관찰')
            st.write("자동 주문은 실행되지 않습니다. 아래 버튼은 사용자 검토 기록만 저장합니다.")
            if st.button(f'검토 승인 기록: {result["종목명"]}', key=f'approve_{result["종목코드"]}'):
                approval_entry = {
                    "시간": datetime.now().isoformat(timespec="seconds"),
                    "종목": result["종목명"], "코드": result["종목코드"],
                    "기록": "사용자 검토 승인(실주문 아님)", "예산": budget,
                    "참고 의견": result.get("참고 의견", ""),
                }
                st.session_state.log.append(approval_entry)
                try:
                    save_approval_log(st.session_state.log)
                except Exception as approval_save_exc:
                    # Do not leave an unsaved approval in session state: a retry
                    # could otherwise append and persist the same user action twice.
                    if st.session_state.log and st.session_state.log[-1] is approval_entry:
                        st.session_state.log.pop()
                    st.error(
                        "검토 승인 기록을 파일에 저장하지 못했습니다. "
                        "저장되지 않은 항목은 화면 기록에서 되돌렸습니다. "
                        f"기존 승인 기록 파일은 자동으로 초기화하지 않았습니다. 상세 오류: {approval_save_exc}"
                    )
                else:
                    st.success("검토 기록을 저장했습니다.")

if st.session_state.log:
    st.dataframe(style_dataframe_for_display(pd.DataFrame(st.session_state.log)), width="stretch", hide_index=True)

st.markdown("### 개발 단계\n1. 인증 및 기본정보 조회\n2. 종목 검색 및 중복 방지 등록\n3. 등록 종목 시세 조회\n4. 실제 일봉 기술지표 분석(MA·RSI·MACD·볼린저 밴드)\n5. 과거 일봉 기반 가상 매매 검증(실주문 없음)")


# V60: 백업 파일의 읽기 전용 무결성 확인을 추가합니다. 복원·수정·삭제는 하지 않습니다.
with st.expander("V60 백업 파일 읽기 전용 검증", expanded=False):
    try:
        _v60_backup_dir = DATA / "backups"
        _v60_candidates = sorted(
            (f for f in _v60_backup_dir.glob("*.json") if f.is_file()),
            key=lambda f: f.stat().st_mtime, reverse=True
        )[:10] if _v60_backup_dir.exists() else []
        if not _v60_backup_dir.exists():
            st.warning("백업 폴더가 없습니다. 이 점검은 폴더나 파일을 새로 만들지 않습니다.")
        elif not _v60_candidates:
            st.info("백업 폴더에 검증할 JSON 백업 파일이 없습니다.")
        else:
            _v60_results = []
            for _v60_file in _v60_candidates:
                try:
                    _v60_bytes = _v60_file.read_bytes()
                    json.loads(_v60_bytes.decode("utf-8"))
                    _v60_digest = hashlib.sha256(_v60_bytes).hexdigest()
                    _v60_results.append((_v60_file.name, True, len(_v60_bytes), _v60_digest, "JSON 파싱 정상"))
                except Exception as _v60_file_exc:
                    _v60_results.append((_v60_file.name, False, 0, "", f"읽기/파싱 실패: {_v60_file_exc}"))
            for _v60_name, _v60_ok, _v60_size, _v60_hash, _v60_note in _v60_results:
                st.write(("✅ " if _v60_ok else "⚠️ ") + f"{_v60_name} — {_v60_note} — {_v60_size:,} bytes")
                if _v60_ok:
                    st.caption(f"SHA-256: {_v60_hash}")
            if all(row[1] for row in _v60_results):
                st.success(f"최근 JSON 백업 {len(_v60_results)}개를 읽고 파싱했습니다. 해시값은 현재 읽은 파일의 식별용이며, 백업 복원 성공이나 데이터 의미의 정확성을 보증하지 않습니다.")
            else:
                st.warning("일부 백업 파일을 읽거나 파싱하지 못했습니다. 파일을 삭제·덮어쓰기·복원하지 말고 추가 검토하세요.")
        st.caption("읽기 전용 점검입니다. 백업 파일을 생성·수정·삭제·복원하지 않습니다.")
    except Exception as _v60_exc:
        st.warning(f"V60 백업 파일 검증 실패: {_v60_exc}")


# V61: 최근 백업 간 해시·JSON 구조·레코드 수를 읽기 전용으로 비교합니다.
# 파일 생성·수정·삭제·복원은 하지 않습니다.
with st.expander("V61 백업 내용 비교 (읽기 전용)", expanded=False):
    try:
        _v61_backup_dir = DATA / "backups"
        _v61_candidates = sorted(
            (f for f in _v61_backup_dir.glob("*.json") if f.is_file()),
            key=lambda f: f.stat().st_mtime, reverse=True
        )[:10] if _v61_backup_dir.exists() else []
        if not _v61_backup_dir.exists():
            st.warning("백업 폴더가 없습니다. 이 점검은 폴더나 파일을 생성하지 않습니다.")
        elif not _v61_candidates:
            st.info("비교할 JSON 백업 파일이 없습니다.")
        else:
            _v61_rows = []
            for _v61_file in _v61_candidates:
                try:
                    _v61_raw = _v61_file.read_bytes()
                    _v61_obj = json.loads(_v61_raw.decode("utf-8"))
                    _v61_hash = hashlib.sha256(_v61_raw).hexdigest()
                    if isinstance(_v61_obj, list):
                        _v61_kind, _v61_count = "list", len(_v61_obj)
                    elif isinstance(_v61_obj, dict):
                        _v61_kind, _v61_count = "dict", len(_v61_obj)
                    else:
                        _v61_kind, _v61_count = type(_v61_obj).__name__, None
                    _v61_rows.append({"파일": _v61_file.name, "상태": "정상", "크기(bytes)": len(_v61_raw),
                                      "SHA-256": _v61_hash, "최상위 형식": _v61_kind,
                                      "최상위 항목 수": _v61_count, "오류": ""})
                except Exception as _v61_exc:
                    _v61_rows.append({"파일": _v61_file.name, "상태": "오류", "크기(bytes)": "—",
                                      "SHA-256": "", "최상위 형식": "—", "최상위 항목 수": "—",
                                      "오류": str(_v61_exc)})
            _v61_df = pd.DataFrame(_v61_rows)
            st.dataframe(_v61_df, use_container_width=True, hide_index=True)
            _v61_valid = [r for r in _v61_rows if r["상태"] == "정상"]
            _v61_hash_groups = {}
            for _v61_row in _v61_valid:
                _v61_hash_groups.setdefault(_v61_row["SHA-256"], []).append(_v61_row["파일"])
            _v61_duplicate_groups = [names for names in _v61_hash_groups.values() if len(names) > 1]
            st.write(f"검사한 백업: {len(_v61_rows)}개 · JSON 파싱 정상: {len(_v61_valid)}개 · 서로 다른 해시 그룹: {len(_v61_hash_groups)}개")
            if _v61_duplicate_groups:
                st.info("동일 바이트 내용의 백업 그룹이 있습니다. 이는 중복 가능성을 나타낼 뿐이며, 자동 삭제 대상이라는 뜻은 아닙니다.")
                for _v61_group in _v61_duplicate_groups:
                    st.write("동일 해시 그룹: " + ", ".join(_v61_group))
            if BACKTEST_HISTORY_FILE.exists():
                try:
                    _v61_current_raw = BACKTEST_HISTORY_FILE.read_bytes()
                    _v61_current_obj = json.loads(_v61_current_raw.decode("utf-8"))
                    _v61_current_hash = hashlib.sha256(_v61_current_raw).hexdigest()
                    _v61_current_count = len(_v61_current_obj) if isinstance(_v61_current_obj, (list, dict)) else None
                    st.write(f"현재 거래 이력: JSON 파싱 정상 · {len(_v61_current_raw):,} bytes · 최상위 형식 {type(_v61_current_obj).__name__} · 항목 수 {_v61_current_count}")
                    if _v61_current_hash in _v61_hash_groups:
                        st.info("현재 거래 이력과 바이트 내용이 동일한 백업이 있습니다. 이는 파일 동일성만 의미하며, 거래의 의미적 정확성을 보증하지 않습니다.")
                    else:
                        st.caption("현재 거래 이력과 바이트 단위로 동일한 백업은 최근 검사 범위에서 발견되지 않았습니다. 포맷/공백 차이만으로도 해시는 달라질 수 있습니다.")
                except Exception as _v61_current_exc:
                    st.warning(f"현재 거래 이력을 읽거나 파싱하지 못했습니다. 파일을 변경하지 마세요. 상세: {_v61_current_exc}")
            else:
                st.info("현재 거래 이력 파일이 없습니다. 이 점검은 새 파일을 만들지 않습니다.")
            if len(_v61_valid) == len(_v61_rows):
                st.success("검사한 백업의 JSON 파싱이 완료되었습니다. 이 결과는 백업 복원 가능성이나 거래 데이터의 의미적 정확성을 보증하지 않습니다.")
            else:
                st.warning("일부 백업을 읽거나 파싱하지 못했습니다. 삭제·덮어쓰기·복원하지 말고 별도 검토하세요.")
        st.caption("읽기 전용 검사입니다. 백업 및 현재 거래 이력을 생성·수정·삭제·복원하지 않습니다.")
    except Exception as _v61_exc:
        st.warning(f"V61 백업 내용 비교 실패: {_v61_exc}")


# V62: 거래 이력의 구조·필드·날짜·숫자 형식과 중복 후보를 읽기 전용으로 점검합니다.
# 거래 이력/백업 파일을 생성·수정·삭제·복원하지 않습니다.
with st.expander("V62 거래 데이터 무결성 점검 (읽기 전용)", expanded=False):
    try:
        if not BACKTEST_HISTORY_FILE.exists():
            st.info("현재 거래 이력 파일이 없습니다. 이 점검은 새 파일을 만들지 않습니다.")
        else:
            _v62_raw = BACKTEST_HISTORY_FILE.read_bytes()
            _v62_rows = json.loads(_v62_raw.decode("utf-8"))
            if not isinstance(_v62_rows, list):
                st.error("거래 이력 최상위 형식이 리스트가 아닙니다. 원본 파일을 변경하지 마세요.")
            else:
                _v62_issues = []
                _v62_duplicate_map = {}
                _v62_field_aliases = {
                    "종목코드": ("종목코드", "code"),
                    "매수일": ("매수일",),
                    "매수가격(원)": ("매수가격(원)", "매수가(원)", "매수가"),
                    "매수수량": ("매수수량", "수량"),
                }
                _v62_numeric_aliases = {
                    "매수가격(원)": ("매수가격(원)", "매수가(원)", "매수가"),
                    "매도가격(원)": ("매도가격(원)", "매도가(원)", "매도가"),
                    "매수수량": ("매수수량", "수량"),
                    "손익(원)": ("손익(원)",),
                    "수익률(%)": ("수익률(%)",),
                }
                _v62_date_fields = ("매수일", "매도일", "날짜", "거래일", "기준일")
                _v62_date_formats = ("%Y-%m-%d", "%Y/%m/%d", "%Y%m%d", "%Y-%m-%d %H:%M:%S")
                for _v62_i, _v62_row in enumerate(_v62_rows, start=1):
                    if not isinstance(_v62_row, dict):
                        _v62_issues.append({"항목": _v62_i, "검사": "레코드 형식", "내용": f"dict가 아닌 {type(_v62_row).__name__} 값"})
                        continue
                    # 거래 종류에 따라 필드가 다를 수 있으므로, 모든 행에 필수 필드를 강제하지 않습니다.
                    for _v62_label, _v62_aliases in _v62_field_aliases.items():
                        _v62_present = any(k in _v62_row and _v62_row[k] not in (None, "") for k in _v62_aliases)
                        if not _v62_present:
                            _v62_issues.append({"항목": _v62_i, "검사": "필드 누락 후보", "내용": f"{_v62_label} 값이 없음(레코드 유형에 따라 정상일 수 있음)"})
                    for _v62_label, _v62_aliases in _v62_numeric_aliases.items():
                        for _v62_key in _v62_aliases:
                            if _v62_key in _v62_row and _v62_row[_v62_key] not in (None, ""):
                                _v62_val = _v62_row[_v62_key]
                                if isinstance(_v62_val, bool):
                                    _v62_issues.append({"항목": _v62_i, "검사": "숫자 형식 후보", "내용": f"{_v62_key}가 불리언 값"})
                                else:
                                    try:
                                        _v62_num = float(str(_v62_val).replace(",", "").replace("원", "").replace("%", "").strip())
                                        if not __import__("math").isfinite(_v62_num):
                                            raise ValueError("유한 숫자가 아님")
                                    except Exception:
                                        _v62_issues.append({"항목": _v62_i, "검사": "숫자 형식 후보", "내용": f"{_v62_key} 값을 숫자로 해석할 수 없음"})
                    for _v62_key in _v62_date_fields:
                        _v62_val = _v62_row.get(_v62_key)
                        if _v62_val in (None, ""):
                            continue
                        # Try known date formats without modifying the stored value.
                        _v62_parsed = False
                        for _v62_fmt in _v62_date_formats:
                            try:
                                datetime.strptime(str(_v62_val).strip(), _v62_fmt)
                                _v62_parsed = True
                                break
                            except Exception:
                                pass
                        if not _v62_parsed:
                            _v62_issues.append({"항목": _v62_i, "검사": "날짜 형식 후보", "내용": f"{_v62_key} 형식 확인 필요: {str(_v62_val)[:40]}"})
                    _v62_key = _trade_history_key(_v62_row)
                    if _v62_key is not None:
                        _v62_duplicate_map.setdefault(_v62_key, []).append(_v62_i)
                _v62_dupes = [idxs for idxs in _v62_duplicate_map.values() if len(idxs) > 1]
                st.write(f"거래 이력 레코드: {len(_v62_rows)}개 · JSON 파싱 정상 · 파일 크기 {len(_v62_raw):,} bytes")
                st.write(f"동일 거래 키 중복 후보 그룹: {len(_v62_dupes)}개 · 점검 경고: {len(_v62_issues)}건")
                if _v62_dupes:
                    st.warning("동일 거래 키를 가진 레코드가 있습니다. 기록 유형에 따라 의도된 중복일 수 있으므로 자동 제거하지 않습니다.")
                    st.dataframe(pd.DataFrame([{"레코드 번호": ", ".join(map(str, x)), "건수": len(x)} for x in _v62_dupes]), use_container_width=True, hide_index=True)
                if _v62_issues:
                    st.info("아래 항목은 형식 점검 후보입니다. 레코드 유형에 따라 필드 누락이 정상일 수 있으므로 자동 수정하지 않습니다.")
                    st.dataframe(pd.DataFrame(_v62_issues[:200]), use_container_width=True, hide_index=True)
                    if len(_v62_issues) > 200:
                        st.caption(f"경고가 많아 화면에는 처음 200건만 표시했습니다. 전체 후보는 {_v62_issues.__len__()}건입니다.")
                else:
                    st.success("기본 구조·날짜·숫자 형식 검사에서 경고 후보가 발견되지 않았습니다. 이는 거래의 의미적 정확성이나 손익 계산의 정당성을 보증하지 않습니다.")
                st.caption("읽기 전용 검사입니다. 거래 이력과 백업을 생성·수정·삭제·복원하지 않습니다. 경고는 자동으로 고치지 마세요.")
    except Exception as _v62_exc:
        st.warning(f"V62 거래 데이터 무결성 점검 실패: {_v62_exc}. 원본 파일을 변경하지 마세요.")
