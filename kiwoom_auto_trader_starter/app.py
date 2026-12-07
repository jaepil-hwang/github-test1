import os
import json
import time
import hashlib
import threading
from pathlib import Path
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

import pandas as pd
import requests
import streamlit as st

from engine import (load_watchlist, save_watchlist, default_watchlist,
                    load_trading_settings, save_trading_settings,
                    append_analysis_report, load_analysis_reports)
from order_engine import build_entry_intent, OrderRejected, OrderLedger, reconcile_unresolved_orders
from account_reader import KiwoomMockAccountReader, AccountReadError

BASE_URL = "https://mockapi.kiwoom.com"
_KIWOOM_RATE_LOCK = threading.Lock()
_KIWOOM_LAST_REQUEST = {}


def _kiwoom_post(url, *args, **kwargs):
    """Enforce Kiwoom's per-token request spacing across all app sessions."""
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


DATA = Path("data")
DATA.mkdir(exist_ok=True)
WATCHFILE = DATA / "watchlist.json"
ARCHIVEFILE = DATA / "watchlist_archive.json"
TRADING_SETTINGS_FILE = DATA / "trading_settings.json"
ANALYSIS_REPORT_FILE = DATA / "analysis_reports.json"
BACKTEST_HISTORY_FILE = DATA / "backtest_trade_history.json"

def load_backtest_history():
    try:
        return json.loads(BACKTEST_HISTORY_FILE.read_text(encoding="utf-8")) if BACKTEST_HISTORY_FILE.exists() else []
    except Exception:
        return []

def save_backtest_history(rows):
    BACKTEST_HISTORY_FILE.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")

def load_archive():
    try:
        return json.loads(ARCHIVEFILE.read_text(encoding="utf-8")) if ARCHIVEFILE.exists() else []
    except Exception:
        return []

def save_archive(rows):
    ARCHIVEFILE.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")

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
            normalized.append({"code": code, "name": name or code})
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

    r = _kiwoom_post(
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
    if not isinstance(payload, dict):
        raise RuntimeError(f"{operation}: 응답 JSON 형식이 객체가 아닙니다.")
    return_code = payload.get("return_code")
    if return_code is None or str(return_code) != "0":
        code = "누락" if return_code is None else str(return_code)
        message = str(payload.get("return_msg", "키움 API 오류"))
        if code in {"429", "-200"} or "과부하" in message or "조회 횟수" in message or "초과" in message:
            raise RuntimeError(f"RATE_LIMIT:{code}: {message}")
        raise RuntimeError(f"{operation} 오류 {code}: {message}")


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
    response = _kiwoom_post(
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
            response = _kiwoom_post(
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
        return abs(float(text))
    except (TypeError, ValueError):
        return None


@st.cache_data(ttl=15 * 60, show_spinner=False)
def get_daily_history_cached(code, token, base_date):
    """키움 일봉 API(ka10081)에서 실제 일봉 데이터를 조회하고 15분 캐시합니다."""
    response = _kiwoom_post(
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
        close = _to_number(row.get("cur_prc"))
        if close is None or close <= 0:
            continue
        parsed.append({
            "date": str(row.get("dt", "")),
            "open": _to_number(row.get("open_pric")),
            "high": _to_number(row.get("high_pric")),
            "low": _to_number(row.get("low_pric")),
            "close": close,
            "volume": _to_number(row.get("trde_qty")),
        })
    frame = pd.DataFrame(parsed)
    if frame.empty:
        raise RuntimeError("일봉 응답에서 유효한 종가를 찾지 못했습니다.")
    frame = frame.drop_duplicates(subset=["date"]).sort_values("date").reset_index(drop=True)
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


def _is_strategy_entry_signal(strategy_name, close, rsi, macd, macd_signal, previous_macd, previous_macd_signal, bb_mid, bb_upper):
    required = [close, rsi, macd, macd_signal]
    if any(value is None or pd.isna(value) for value in required):
        return False
    cross_up = (
        previous_macd is not None
        and previous_macd_signal is not None
        and not pd.isna(previous_macd)
        and not pd.isna(previous_macd_signal)
        and previous_macd <= previous_macd_signal
        and macd > macd_signal
    )
    if strategy_name == "추세 돌파":
        return bb_upper is not None and not pd.isna(bb_upper) and cross_up and close > bb_upper and rsi < 75
    if strategy_name == "눌림목":
        return bb_mid is not None and not pd.isna(bb_mid) and bb_mid > 0 and bb_mid <= close <= bb_mid * 1.02 and macd > macd_signal and 40 <= rsi <= 65
    return bb_mid is not None and not pd.isna(bb_mid) and cross_up and close > bb_mid and 40 <= rsi <= 70


def analyze_real_history(code, name, rows, budget, target_pct, stop_pct, strategy_name="복합 전략"):
    """실제 일봉만으로 기술 지표를 계산합니다. 데이터가 부족하면 신호를 만들지 않습니다."""
    df = pd.DataFrame(rows).copy()
    if df.empty or "close" not in df or len(df) < 5:
        return {"종목명": name, "종목코드": code, "분석상태": "데이터 부족", "최근 종가": None, "5일선": None, "20일선": None, "60일선": None, "RSI(14)": None, "20일 수익률(%)": None, "최근 거래량": None, "20일 평균 거래량": None, "참고 의견": "유효한 일봉 5개 이상 필요", "매수가 참고(원)": None, "목표가 참고(원)": None, "손실 기준가 참고(원)": None, "예산 기준 수량": None}
    close = pd.to_numeric(df["close"], errors="coerce")
    volume = pd.to_numeric(df.get("volume", pd.Series(index=df.index, dtype=float)), errors="coerce")
    df = df.loc[close.notna() & (close > 0)].copy()
    if df.empty:
        return {"종목명": name, "종목코드": code, "분석상태": "데이터 부족", "최근 종가": None, "5일선": None, "20일선": None, "60일선": None, "RSI(14)": None, "20일 수익률(%)": None, "최근 거래량": None, "20일 평균 거래량": None, "참고 의견": "유효한 양수 종가가 없습니다", "매수가 참고(원)": None, "목표가 참고(원)": None, "손실 기준가 참고(원)": None, "예산 기준 수량": None}
    if "date" in df:
        df["date"] = df["date"].astype(str)
        df = df.drop_duplicates(subset=["date"]).sort_values("date").reset_index(drop=True)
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
    previous_macd = float(macd_line.iloc[-2]) if len(macd_line) >= 2 and pd.notna(macd_line.iloc[-2]) else None
    previous_macd_signal = float(macd_signal.iloc[-2]) if len(macd_signal) >= 2 and pd.notna(macd_signal.iloc[-2]) else None
    strategy_band_ready = bb_upper is not None if strategy_name == "추세 돌파" else bb_mid is not None
    indicators_ready = rsi is not None and macd_value is not None and macd_signal_value is not None and strategy_band_ready
    if not indicators_ready:
        signal = "데이터 더 필요"
        status = "전략 지표 계산에 필요한 일봉 데이터 부족"
        entry_price = target_price = stop_price = None
        shares = None
    else:
        entry_signal = _is_strategy_entry_signal(
            strategy_name, last, rsi, macd_value, macd_signal_value,
            previous_macd, previous_macd_signal, bb_mid, bb_upper,
        )
        signal = "매수 신호 후보" if entry_signal else "조건 미충족"
        status = "규칙 기반 참고 신호(주문 미전송)"
        entry_price = int(round(last)) if entry_signal else None
        target_price = round(entry_price * (1 + target_pct / 100)) if entry_price is not None else None
        stop_price = round(entry_price * (1 - stop_pct / 100)) if entry_price is not None else None
        shares = int(budget // entry_price) if entry_price else None
    return {
        "종목명": name, "종목코드": code, "분석상태": status, "기준일": str(df["date"].iloc[-1]) if "date" in df else "",
        "최근 종가": int(last), "5일선": round(ma5, 2) if ma5 is not None else None,
        "20일선": round(ma20, 2) if ma20 is not None else None, "60일선": round(ma60, 2) if ma60 is not None else None,
        "RSI(14)": round(rsi, 2) if rsi is not None else None, "20일 수익률(%)": round(ret20, 2) if ret20 is not None else None,
        "MACD 참고 신호": macd_signal_text,
        "볼린저 밴드 위치": bb_position,
        "최근 거래량": int(latest_volume) if latest_volume is not None else None,
        "20일 평균 거래량": int(avg_volume20) if avg_volume20 is not None else None,
        "참고 의견": signal, "매수가 참고(원)": entry_price, "목표가 참고(원)": target_price, "손실 기준가 참고(원)": stop_price,
        "예산 기준 수량": shares, "예상 매수금액(원)": shares * entry_price if shares is not None and entry_price is not None else None,
        # 상세 지표 수치는 요청에 따라 예상 매수금액 뒤쪽에 배치
        "MACD(12,26)": round(macd_value, 3) if macd_value is not None else None,
        "MACD 시그널(9)": round(macd_signal_value, 3) if macd_signal_value is not None else None,
        "MACD 히스토그램": round(macd_hist_value, 3) if macd_hist_value is not None else None,
        "볼린저 상단(20,2)": round(bb_upper, 2) if bb_upper is not None else None,
        "볼린저 중심선": round(bb_mid, 2) if bb_mid is not None else None,
        "볼린저 하단(20,2)": round(bb_lower, 2) if bb_lower is not None else None,
        "볼린저 밴드폭(%)": round(bb_width_pct, 2) if bb_width_pct is not None else None,
    }

def backtest_history(code, name, rows, budget, target_pct, stop_pct, strategy_name):
    """과거 일봉을 이용한 단일 포지션 가상 검증. 신호는 다음 거래일 시가에 체결한다고 가정합니다."""
    df = pd.DataFrame(rows).copy()
    if df.empty or "close" not in df:
        return {"종목명": name, "종목코드": code, "상태": "데이터 없음"}, []
    for col in ("open", "high", "low", "close", "volume"):
        if col not in df:
            df[col] = None
        df[col] = pd.to_numeric(df[col], errors="coerce")
    df["date"] = df.get("date", pd.Series(range(len(df)))).astype(str)
    df = df.dropna(subset=["close"]).sort_values("date").drop_duplicates("date").reset_index(drop=True)
    if len(df) < 40:
        return {"종목명": name, "종목코드": code, "상태": f"데이터 부족({len(df)}개, 최소 40개 필요)"}, []

    close = df["close"]
    df["ma5"] = close.rolling(5).mean()
    df["ma20"] = close.rolling(20).mean()
    df["rsi"] = 100 - (100 / (1 + close.diff().clip(lower=0).rolling(14).mean() /
                              (-close.diff().clip(upper=0)).rolling(14).mean().replace(0, float("nan"))))
    # RSI가 계산되지 않는 무하락 구간은 100으로 처리합니다.
    losses = (-close.diff().clip(upper=0)).rolling(14).mean()
    gains = close.diff().clip(lower=0).rolling(14).mean()
    df.loc[(losses == 0) & (gains > 0), "rsi"] = 100.0
    df.loc[(losses == 0) & (gains == 0), "rsi"] = 50.0
    ema12 = close.ewm(span=12, adjust=False, min_periods=12).mean()
    ema26 = close.ewm(span=26, adjust=False, min_periods=26).mean()
    df["macd"] = ema12 - ema26
    df["macd_signal"] = df["macd"].ewm(span=9, adjust=False, min_periods=9).mean()
    df["bb_mid"] = close.rolling(20).mean()
    std = close.rolling(20).std(ddof=0)
    df["bb_upper"] = df["bb_mid"] + 2 * std
    df["bb_lower"] = df["bb_mid"] - 2 * std

    trades = []
    position = None
    # i일의 매매는 i-1일 종가까지 알려진 지표로 판단하고 i일 시가에 체결합니다.
    for i in range(1, len(df)):
        prev = df.iloc[i - 1]
        bar = df.iloc[i]
        date = str(bar["date"])
        op = float(bar["open"]) if pd.notna(bar["open"]) and bar["open"] > 0 else float(bar["close"])
        high = float(bar["high"]) if pd.notna(bar["high"]) and bar["high"] > 0 else float(bar["close"])
        low = float(bar["low"]) if pd.notna(bar["low"]) and bar["low"] > 0 else float(bar["close"])

        # 포지션이 있으면 일중 손절/목표가를 먼저 확인합니다. 같은 날 둘 다 닿으면 보수적으로 손절 우선.
        if position is not None:
            exit_price = None
            exit_reason = ""
            if low <= position["stop_price"]:
                exit_price, exit_reason = position["stop_price"], "손절 기준 도달"
            elif high >= position["target_price"]:
                exit_price, exit_reason = position["target_price"], "목표 수익 도달"
            else:
                pprev2 = df.iloc[i - 2] if i >= 2 else None
                macd_cross_down = (pprev2 is not None and pd.notna(pprev2["macd"]) and pd.notna(pprev2["macd_signal"])
                                   and pd.notna(prev["macd"]) and pd.notna(prev["macd_signal"])
                                   and pprev2["macd"] >= pprev2["macd_signal"] and prev["macd"] < prev["macd_signal"])
                if macd_cross_down or (pd.notna(prev["close"]) and pd.notna(prev["bb_mid"]) and prev["close"] < prev["bb_mid"]):
                    exit_price, exit_reason = op, "MACD 하향 교차/중심선 하회"
            if exit_price is not None:
                pnl = (exit_price - position["entry_price"]) * position["shares"]
                trades.append({"종목명": name, "종목코드": code, "매수일": position["entry_date"], "매도가격(원)": round(exit_price),
                               "매도일": date, "매수수량": position["shares"], "매수가격(원)": round(position["entry_price"]),
                               "손익(원)": round(pnl), "수익률(%)": round((exit_price / position["entry_price"] - 1) * 100, 2), "매도사유": exit_reason})
                position = None

        # 전날까지 계산된 신호로 다음 날 시가 매수. 전략별 조건을 명시적으로 정의합니다.
        prev2 = df.iloc[i - 2] if i >= 2 else None
        buy_signal = _is_strategy_entry_signal(
            strategy_name,
            prev["close"],
            prev["rsi"],
            prev["macd"],
            prev["macd_signal"],
            prev2["macd"] if prev2 is not None else None,
            prev2["macd_signal"] if prev2 is not None else None,
            prev["bb_mid"],
            prev["bb_upper"],
        )
        if position is None and buy_signal and op > 0:
            shares = int(budget // op)
            if shares > 0:
                position = {"entry_date": date, "entry_price": op, "shares": shares,
                            "stop_price": op * (1 - stop_pct / 100), "target_price": op * (1 + target_pct / 100)}

    # 마지막 날짜 종가로 열린 포지션을 청산해 미실현 손익이 빠지지 않게 합니다.
    if position is not None:
        last = df.iloc[-1]
        exit_price = float(last["close"])
        pnl = (exit_price - position["entry_price"]) * position["shares"]
        trades.append({"종목명": name, "종목코드": code, "매수일": position["entry_date"], "매도가격(원)": round(exit_price),
                       "매도일": str(last["date"]), "매수수량": position["shares"], "매수가격(원)": round(position["entry_price"]),
                       "손익(원)": round(pnl), "수익률(%)": round((exit_price / position["entry_price"] - 1) * 100, 2), "매도사유": "마지막 날짜 종가 청산"})

    if trades:
        tdf = pd.DataFrame(trades)
        wins = int((tdf["손익(원)"] > 0).sum())
        total_pnl = int(tdf["손익(원)"].sum())
        win_rate = wins / len(tdf) * 100
        returns = tdf["수익률(%)"].astype(float)
        avg_return = float(returns.mean())
    else:
        total_pnl, win_rate, avg_return = 0, 0.0, 0.0
    summary = {"종목명": name, "종목코드": code, "검증 시작일": str(df["date"].iloc[0]), "검증 종료일": str(df["date"].iloc[-1]),
               "일봉 수": len(df), "거래 횟수": len(trades), "승률(%)": round(win_rate, 2), "평균 거래 수익률(%)": round(avg_return, 2),
               "누적 손익(원)": total_pnl, "상태": "완료" if trades else "조건 충족 거래 없음"}
    return summary, trades


st.set_page_config(page_title="키움 국내주식 매매 도우미", layout="wide")
st.title("📈 키움 국내주식 매매 도우미")
st.caption("키움 모의투자 API 시세 조회 + 데모 분석. 실제 주문은 전송하지 않습니다.")

if "watchlist" not in st.session_state:
    loaded_watchlist = load_watchlist(WATCHFILE)
    st.session_state.watchlist = normalize_stock_rows(loaded_watchlist if loaded_watchlist else default_watchlist())
if "archived_watchlist" not in st.session_state:
    st.session_state.archived_watchlist = normalize_stock_rows(load_archive())
if "stock_search_results" not in st.session_state:
    st.session_state.stock_search_results = []
if "stock_search_query" not in st.session_state:
    st.session_state.stock_search_query = ""

trading_settings = load_trading_settings(TRADING_SETTINGS_FILE)
strategy_options = ["복합 전략", "추세 돌파", "눌림목"]
with st.sidebar:
    strategy = st.selectbox("매매 전략", strategy_options, index=strategy_options.index(trading_settings["strategy"]))
    budget = st.number_input("종목별 매수 한도(원)", 100000, 100000000, int(trading_settings["budget_krw"]), 100000)
    target_pct = st.number_input("목표 수익률(%)", 0.5, 30.0, float(trading_settings["target_pct"]), 0.5)
    stop_pct = st.number_input("손실 제한 기준(%)", 0.5, 20.0, float(trading_settings["stop_pct"]), 0.5)
    st.caption("아래 위험 한도는 모의 자동주문용 초기 설정이며, 현재 버전은 주문을 전송하지 않습니다.")
    max_positions = st.number_input("최대 동시 보유 종목", 1, 20, int(trading_settings["max_positions"]), 1)
    max_total_exposure = st.number_input("총 투자 한도(원)", 100000, 100000000, int(trading_settings["max_total_exposure_krw"]), 100000)
    max_daily_loss = st.number_input("일일 손실 중단 한도(원, 0=중단)", 0, 100000000, int(trading_settings["max_daily_loss_krw"]), 10000)
    if st.button("매매 설정 저장", key="save_trading_settings"):
        save_trading_settings(TRADING_SETTINGS_FILE, {
            "strategy": strategy,
            "budget_krw": int(budget),
            "target_pct": float(target_pct),
            "stop_pct": float(stop_pct),
            "max_positions": int(max_positions),
            "max_total_exposure_krw": int(max_total_exposure),
            "max_daily_loss_krw": int(max_daily_loss),
        })
        st.success("매매 설정을 저장했습니다.")
    use_api = st.checkbox("키움 모의투자 API 시세 조회 사용", value=True)
    st.warning("현재 버전은 과거 데이터 검증만 합니다. 실제/모의 주문은 전송하지 않습니다.")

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
            st.session_state.watchlist.append({"code": selected_stock["code"], "name": selected_stock["name"]})
            save_watchlist(WATCHFILE, st.session_state.watchlist)
            st.session_state.stock_search_results = []
            st.success(f'{selected_stock["name"]} ({selected_stock["code"]}) 등록 완료!')
            st.rerun()

# 등록종목과 보관종목을 좌우로 배치해 한 화면에서 관리합니다.
active_col, archive_col = st.columns([1.05, 1.0], gap="large")

with active_col:
    st.subheader("등록종목 관리")
    st.caption("등록된 종목 · 종목명 → 종목코드")
    if st.session_state.watchlist:
        st.dataframe(display_stock_rows(st.session_state.watchlist), use_container_width=True, hide_index=True)
        st.caption("관심목록에서 제외할 종목은 오른쪽 '보관종목관리'에서 선택하세요. 과거 가상매매 거래 이력은 삭제되지 않습니다.")
    else:
        st.info("현재 등록된 종목이 없습니다. 보관 목록에서 복구하거나 새 종목을 등록하세요.")

with archive_col:
    st.subheader("보관종목관리")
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
            st.session_state.watchlist = [x for x in st.session_state.watchlist if x["code"] != code_to_archive]
            if not any(x["code"] == code_to_archive for x in st.session_state.archived_watchlist):
                st.session_state.archived_watchlist.append(moving)
            save_watchlist(WATCHFILE, st.session_state.watchlist)
            save_archive(st.session_state.archived_watchlist)
            st.success(f'{moving.get("name") or code_to_archive} 종목을 보관했습니다. 거래 이력은 유지됩니다.')
            st.rerun()
    else:
        st.info("보관할 등록 종목이 없습니다.")
    st.divider()
    st.caption("보관한 종목은 시세 조회 및 신규 검증 대상에서 제외됩니다.")
    if st.session_state.archived_watchlist:
        st.dataframe(display_stock_rows(st.session_state.archived_watchlist), use_container_width=True, hide_index=True)
        restore_labels = {f'{x.get("name") or x.get("code")} ({x.get("code")})': x.get("code") for x in st.session_state.archived_watchlist}
        restore_choice = st.selectbox("복구할 종목 선택", list(restore_labels), key="restore_stock_choice")
        if st.button("선택 종목 복구", key="restore_stock_button"):
            restore_code = restore_labels[restore_choice]
            restored = next(x for x in st.session_state.archived_watchlist if x["code"] == restore_code)
            st.session_state.archived_watchlist = [x for x in st.session_state.archived_watchlist if x["code"] != restore_code]
            if not any(x["code"] == restore_code for x in st.session_state.watchlist):
                st.session_state.watchlist.append(restored)
            save_watchlist(WATCHFILE, st.session_state.watchlist)
            save_archive(st.session_state.archived_watchlist)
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
    st.dataframe(pd.DataFrame(st.session_state["kiwoom_quotes"]), use_container_width=True, hide_index=True)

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
                        analysis_rows.append(analyze_real_history(code, item["name"], history, budget, target_pct, stop_pct, strategy))
                    except Exception as exc:
                        analysis_rows.append({"종목명": item["name"], "종목코드": code, "분석상태": "분석 실패", "참고 의견": f"일봉 데이터를 가져오지 못했습니다: {exc}"})
            analysis_time = datetime.now(ZoneInfo("Asia/Seoul")).isoformat(timespec="microseconds")
            report = {
                "analysis_id": hashlib.sha256(f"{analysis_time}|{strategy}|{budget}|{target_pct}|{stop_pct}".encode("utf-8")).hexdigest(),
                "analyzed_at": analysis_time,
                "strategy": strategy,
                "budget_krw": int(budget),
                "target_pct": float(target_pct),
                "stop_pct": float(stop_pct),
            "max_positions": int(max_positions),
            "max_total_exposure_krw": int(max_total_exposure),
            "max_daily_loss_krw": int(max_daily_loss),
                "data_source": "Kiwoom mock API daily candles",
                "symbols": analysis_rows,
            }
            append_analysis_report(ANALYSIS_REPORT_FILE, report)
            st.session_state["real_analysis_rows"] = analysis_rows
            st.session_state["real_analysis_time"] = analysis_time
            st.session_state["real_analysis_report"] = report
        except Exception as exc:
            st.error(f"실제 일봉 분석을 시작하지 못했습니다: {exc}")
if "real_analysis_rows" in st.session_state:
    st.caption(f'분석 실행 시각: {st.session_state.get("real_analysis_time", "알 수 없음")}')
    st.dataframe(pd.DataFrame(st.session_state["real_analysis_rows"]), use_container_width=True, hide_index=True)
    st.caption("MACD와 볼린저 밴드는 기술적 참고 지표입니다. 밴드 돌파나 MACD 교차만으로 매수·매도를 결정하지 마세요.")
else:
    st.info("‘실제 일봉 분석 실행’을 누르면 일봉 데이터를 조회합니다. 과거 데이터가 충분하지 않거나 API에서 제공되지 않으면 해당 종목은 분석 불가로 표시됩니다.")

with st.expander("저장된 분석 리포트", expanded=False):
    saved_reports = load_analysis_reports(ANALYSIS_REPORT_FILE)
    if saved_reports:
        st.caption(f"최근 {len(saved_reports)}개 분석 실행 기록을 보관합니다.")
        latest_report = saved_reports[-1]
        st.write(f"최근 분석 시각: {latest_report['analyzed_at']} · 전략: {latest_report['strategy']}")
        st.dataframe(pd.DataFrame(latest_report["symbols"]), use_container_width=True, hide_index=True)
        st.download_button(
            "전체 분석 리포트 JSON 다운로드",
            data=json.dumps(saved_reports, ensure_ascii=False, indent=2).encode("utf-8"),
            file_name="kiwoom_analysis_reports.json",
            mime="application/json",
        )
    else:
        st.info("아직 저장된 분석 리포트가 없습니다.")
st.subheader("4. 과거 데이터 기반 가상 매매 검증")
st.caption("매수·매도 조건과 손익 시뮬레이션을 결합합니다. 신호는 전 거래일 데이터로 판단하고 다음 거래일 시가에 체결하는 가정이며, 수수료·세금·슬리피지는 제외합니다. 실제 주문은 전송하지 않습니다.")
if st.button("가상 매매 검증 실행", type="primary", key="run_backtest", disabled=not use_api):
    app_key = os.getenv("KIWOOM_APP_KEY")
    secret_key = os.getenv("KIWOOM_SECRET_KEY")
    if not app_key or not secret_key:
        st.error("환경변수를 찾을 수 없습니다. 키를 등록한 새 명령 프롬프트에서 Streamlit을 실행하세요.")
    else:
        try:
            token = get_token(app_key, secret_key)
            summaries, all_trades = [], []
            base_date = datetime.now().strftime("%Y%m%d")
            with st.spinner("과거 일봉 데이터를 조회해 가상 매매를 검증합니다..."):
                for i, item in enumerate(st.session_state.watchlist):
                    if i:
                        time.sleep(1.5)
                    code = str(item["code"])
                    try:
                        history = get_daily_history_with_retry(code, token, base_date)
                        summary, trades = backtest_history(code, item["name"], history, budget, target_pct, stop_pct, strategy)
                        summaries.append(summary)
                        all_trades.extend(trades)
                    except Exception as exc:
                        summaries.append({"종목명": item["name"], "종목코드": code, "상태": f"검증 실패: {exc}"})
            st.session_state["backtest_summaries"] = summaries
            st.session_state["backtest_trades"] = all_trades
            st.session_state["backtest_time"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            # Persist each verification run so later watchlist archiving/removal cannot erase prior trades.
            history_rows = load_backtest_history()
            for trade in all_trades:
                history_rows.append({**trade, "검증시각": st.session_state["backtest_time"], "검증전략": strategy})
            save_backtest_history(history_rows)
            st.session_state["backtest_strategy"] = strategy
            st.session_state["backtest_budget"] = budget
        except Exception as exc:
            st.error(f"가상 매매 검증을 시작하지 못했습니다: {exc}")
if "backtest_summaries" in st.session_state:
    st.caption(f'검증 시각: {st.session_state.get("backtest_time", "알 수 없음")} · 전략: {st.session_state.get("backtest_strategy", "알 수 없음")} · 종목별 매수 한도: {st.session_state.get("backtest_budget", 0):,}원')
    summary_df = pd.DataFrame(st.session_state["backtest_summaries"])
    summary_first_cols = [c for c in ["종목명", "종목코드"] if c in summary_df.columns]
    summary_df = summary_df[summary_first_cols + [c for c in summary_df.columns if c not in summary_first_cols]]
    if "종목명" in summary_df.columns and "종목코드" in summary_df.columns:
        summary_df["종목명"] = summary_df.apply(
            lambda r: "한미약품" if str(r["종목명"]) == "128940" and str(r["종목코드"]) == "128940" else r["종목명"], axis=1
        )
    st.dataframe(summary_df, use_container_width=True, hide_index=True)
    trades_df = pd.DataFrame(st.session_state.get("backtest_trades", []))
    if not trades_df.empty:
        st.markdown("**가상 매매 내역**")
        # Keep the stock name and code as the first two columns in the table and CSV.
        first_cols = [c for c in ["종목명", "종목코드"] if c in trades_df.columns]
        trades_df = trades_df[first_cols + [c for c in trades_df.columns if c not in first_cols]]
        # Repair the known legacy case where the stored name is the numeric code.
        if "종목명" in trades_df.columns and "종목코드" in trades_df.columns:
            trades_df["종목명"] = trades_df.apply(lambda r: "한미약품" if str(r["종목명"]) == "128940" and str(r["종목코드"]) == "128940" else r["종목명"], axis=1)
        st.dataframe(trades_df, use_container_width=True, hide_index=True)
        st.download_button("가상 매매 내역 CSV 다운로드", data=trades_df.to_csv(index=False).encode("utf-8-sig"), file_name="kiwoom_backtest_trades.csv", mime="text/csv")
    else:
        st.info("검증 기간에 조건을 충족한 매매가 없거나 거래 내역이 없습니다. 이는 매수 신호가 없었다는 뜻일 수 있습니다.")
    st.caption("주의: 과거 성과는 미래 수익을 보장하지 않습니다. 거래비용·세금·슬리피지를 반영하지 않은 참고용 결과이며, API가 반환한 일봉 기간과 데이터 품질에 따라 결과가 달라집니다.")

with st.expander("과거 가상매매 기록 보관함", expanded=False):
    saved_history = load_backtest_history()
    if saved_history:
        history_df = pd.DataFrame(saved_history)
        first_cols = [c for c in ["종목명", "종목코드"] if c in history_df.columns]
        history_df = history_df[first_cols + [c for c in history_df.columns if c not in first_cols]]
        if "종목명" in history_df.columns and "종목코드" in history_df.columns:
            history_df["종목명"] = history_df.apply(lambda r: "한미약품" if str(r["종목명"]) == "128940" and str(r["종목코드"]) == "128940" else r["종목명"], axis=1)
        st.dataframe(history_df, use_container_width=True, hide_index=True)
        st.download_button("과거 가상매매 전체 기록 CSV 다운로드", data=history_df.to_csv(index=False).encode("utf-8-sig"), file_name="kiwoom_backtest_history.csv", mime="text/csv")
    else:
        st.info("아직 저장된 과거 가상매매 기록이 없습니다. 다음 검증 실행부터 자동 보관됩니다.")

st.subheader("5. 모의 계좌 현황 확인 (조회 전용)")
st.caption("보유 잔고와 미체결 주문만 조회합니다. 주문 제출·취소는 하지 않습니다.")
if st.button("모의 잔고·미체결 조회", key="read_mock_account", disabled=not use_api):
    account_app_key = os.getenv("KIWOOM_APP_KEY")
    account_secret_key = os.getenv("KIWOOM_SECRET_KEY")
    if not account_app_key or not account_secret_key:
        st.error("키움 모의투자 API 키 환경변수가 없어 계좌 조회를 시작할 수 없습니다.")
    else:
        try:
            account_token = get_token(account_app_key, account_secret_key)
            partial_account = KiwoomMockAccountReader(account_token).fetch()
            ledger_path = DATA / "orders.sqlite3"
            local_unresolved_orders = (
                OrderLedger(ledger_path).unresolved() if ledger_path.is_file() else []
            )
            order_reconciliation = reconcile_unresolved_orders(
                local_unresolved_orders,
                list(partial_account.pending_orders),
            )
            st.session_state["mock_account_partial"] = {
                "observed_at": partial_account.observed_at.isoformat(),
                "holdings": partial_account.holdings,
                "pending_orders": list(partial_account.pending_orders),
                "available_cash_krw": partial_account.available_cash_krw,
                "daily_pnl_krw": partial_account.daily_pnl_krw,
                "order_reconciliation": order_reconciliation,
                "omitted_empty_lists": list(partial_account.omitted_empty_lists),
                "incomplete_reasons": list(partial_account.incomplete_reasons),
            }
            st.success("모의 계좌 조회를 완료했습니다. 이 조회 결과는 자동 주문에 사용할 수 없습니다.")
        except (AccountReadError, requests.RequestException, RuntimeError, ValueError) as exc:
            st.error(f"모의 계좌 조회 실패: {exc}")

account_partial_view = st.session_state.get("mock_account_partial")
if account_partial_view:
    st.caption(f"조회 시각(UTC): {account_partial_view['observed_at']}")
    cash_view = account_partial_view.get("available_cash_krw")
    st.metric(
        "키움 현금 100% 주문가능금액 (참고)",
        f"₩{cash_view:,}" if cash_view is not None else "조회 불가",
    )
    daily_pnl_view = account_partial_view.get("daily_pnl_krw")
    st.metric(
        "키움 조회 당일 평가손익 (검증 전 참고)",
        f"₩{daily_pnl_view:+,}" if daily_pnl_view is not None else "조회 불가",
    )
    holdings_view = account_partial_view.get("holdings", {})
    if holdings_view:
        st.markdown("**보유 잔고**")
        st.dataframe(
            pd.DataFrame([{"종목코드": code, **values} for code, values in holdings_view.items()]),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("조회된 보유 종목이 없습니다.")
    pending_view = account_partial_view.get("pending_orders", [])
    if pending_view:
        st.markdown("**미체결 주문**")
        st.dataframe(pd.DataFrame(pending_view), use_container_width=True, hide_index=True)
    else:
        st.info("조회된 미체결 주문이 없습니다.")
    omitted_lists = account_partial_view.get("omitted_empty_lists", [])
    if omitted_lists:
        st.warning(
            "키움 성공 응답에서 선택 배열이 생략되어 비어 있는 결과로 표시했습니다. "
            "목록이 비었다고 확정하지 않으며, 계좌 자료는 자동 주문에 사용할 수 없습니다: "
            + ", ".join(omitted_lists)
        )
    reconciliation_view = account_partial_view.get("order_reconciliation", {})
    local_reconciliation = reconciliation_view.get("local_reconciliation", [])
    broker_only_orders = reconciliation_view.get("broker_only_orders", [])
    st.markdown("**주문 원장 대사**")
    if local_reconciliation:
        st.dataframe(pd.DataFrame(local_reconciliation), use_container_width=True, hide_index=True)
    else:
        st.info("대조할 로컬 미확정 주문이 없습니다.")
    if broker_only_orders:
        st.warning("로컬 주문 원장에서 찾지 못한 브로커 주문이 있습니다. 외부 주문 여부를 확인하세요.")
        st.dataframe(pd.DataFrame(broker_only_orders), use_container_width=True, hide_index=True)
    st.caption("미체결 목록에 없는 주문은 체결·취소·거절 중 무엇인지 판정하지 않으며, 로컬 주문 원장의 잠금을 해제하지 않습니다.")
    for reason in account_partial_view.get("incomplete_reasons", []):
        st.info(reason)
    st.warning("당일 평가손익과 전체 계좌 스냅샷은 모의 응답 검증 전입니다. 자동 주문은 계속 차단됩니다.")
else:
    st.info("조회하려면 왼쪽 설정에서 키움 모의투자 API를 켠 뒤 위 버튼을 누르세요.")

st.subheader("6. 사용자 검토 승인 기록")
st.caption("승인은 기록만 저장하며 증권사 주문은 전송되지 않습니다.")
if "log" not in st.session_state:
    try:
        log_path = DATA / "approval_log.json"
        st.session_state.log = json.loads(log_path.read_text(encoding="utf-8")) if log_path.exists() else []
    except Exception:
        st.session_state.log = []

approval_candidates = st.session_state.get("real_analysis_rows", [])
analysis_report = st.session_state.get("real_analysis_report", {})
for result in approval_candidates:
    if result.get("참고 의견") == "매수 신호 후보":
        with st.container(border=True):
            st.write(f'**{result["종목명"]} ({result["종목코드"]})** — 규칙 기반 매수 신호 후보')
            try:
                order_preview = build_entry_intent(
                    result,
                    int(budget),
                    analysis_report.get("analysis_id"),
                )
                st.write("모의 주문 계획 미리보기 — 주문은 전송되지 않습니다.")
                st.json({
                    "종목코드": order_preview.symbol,
                    "방향": "매수",
                    "주문유형": "지정가",
                    "참고 지정가(원)": order_preview.limit_price_krw,
                    "예정 수량": order_preview.quantity,
                    "예정 금액(원)": order_preview.quantity * order_preview.limit_price_krw,
                    "익절 참고가(원)": result.get("목표가 참고(원)"),
                    "손절 참고가(원)": result.get("손실 기준가 참고(원)"),
                    "신호 기준일": result.get("기준일"),
                })
            except (OrderRejected, TypeError, ValueError) as exc:
                st.warning(f"주문 계획을 만들 수 없습니다: {exc}")
            st.info("키움 계좌의 현금·보유·미체결·당일 손익이 완전히 확인되지 않아 자동 주문은 차단되어 있습니다.")
            st.write("아래 버튼은 사용자 검토 기록만 저장합니다.")
            if st.button(f'검토 승인 기록: {result["종목명"]}', key=f'approve_{result["종목코드"]}'):
                st.session_state.log.append({
                    "시간": datetime.now().isoformat(timespec="seconds"),
                    "종목": result["종목명"], "코드": result["종목코드"],
                    "기록": "사용자 검토 승인(실주문 아님)", "예산": budget,
                    "참고 의견": result.get("참고 의견", ""),
                })
                (DATA / "approval_log.json").write_text(
                    json.dumps(st.session_state.log, ensure_ascii=False, indent=2), encoding="utf-8"
                )
                st.success("검토 기록을 저장했습니다.")

if st.session_state.log:
    st.dataframe(pd.DataFrame(st.session_state.log), use_container_width=True, hide_index=True)

st.markdown("### 개발 단계\n1. 인증 및 기본정보 조회\n2. 종목 검색 및 중복 방지 등록\n3. 등록 종목 시세 조회\n4. 실제 일봉 기술지표 분석(MA·RSI·MACD·볼린저 밴드)\n5. 과거 일봉 기반 가상 매매 검증(실주문 없음)\n6. 매수 후보별 모의 주문 계획 미리보기(주문 미전송)\n7. 계좌 현금·당일 손익 규격 확인 후 모의 자동 주문 대사 연결")








