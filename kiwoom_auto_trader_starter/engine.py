import json
import os
from pathlib import Path

DEFAULT_TRADING_SETTINGS = {
    "strategy": "복합 전략",
    "budget_krw": 1_000_000,
    "target_pct": 5.0,
    "stop_pct": 3.0,
    "max_positions": 1,
    "max_total_exposure_krw": 1_000_000,
    "max_daily_loss_krw": 30_000,
}
ANALYSIS_REPORT_LIMIT = 1000


def default_watchlist():
    """Start empty; never imply that sample symbols are trading recommendations."""
    return []


def analyze_stock(code, name, strategy, budget):
    """Keep archived demo imports working without generating synthetic trade signals."""
    return {
        "종목명": name,
        "종목코드": code,
        "기준가(데모)": "비활성",
        "신호": "사용 중지",
        "점수": 0,
        "근거": "가상 가격 기반 데모 분석은 비활성화했습니다. 현재 app.py의 키움 일봉 분석을 사용하세요.",
        "예상 수량(참고)": "미계산",
        "상태": "가상 데이터 분석 및 주문 비활성화",
    }


def load_watchlist(path):
    """Load a watchlist and fail closed when its contents are corrupt."""
    target = Path(path)
    if not target.exists():
        return []
    try:
        items = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"관심종목 파일을 읽을 수 없습니다: {target}") from exc
    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
        raise RuntimeError(f"관심종목 파일 형식이 올바르지 않습니다: {target}")
    return items


def save_watchlist(path, items):
    """Write atomically so an interrupted save does not truncate the watchlist."""
    target = Path(path)
    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
        raise ValueError("관심종목은 객체 목록이어야 합니다.")
    _write_json_atomically(target, items)


def load_trading_settings(path):
    """Load editable analysis/backtest settings, using safe defaults if absent."""
    target = Path(path)
    if not target.exists():
        return DEFAULT_TRADING_SETTINGS.copy()
    try:
        saved = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"매매 설정 파일을 읽을 수 없습니다: {target}") from exc
    if not isinstance(saved, dict):
        raise RuntimeError(f"매매 설정 파일 형식이 올바르지 않습니다: {target}")
    settings = DEFAULT_TRADING_SETTINGS | saved
    _validate_analysis_settings(settings, RuntimeError)
    _validate_risk_settings(settings, RuntimeError)
    return settings


def save_trading_settings(path, settings):
    """Persist validated, user-editable strategy and risk settings atomically."""
    merged = DEFAULT_TRADING_SETTINGS | settings
    _validate_analysis_settings(merged, ValueError)
    _validate_risk_settings(merged, ValueError)
    _write_json_atomically(Path(path), merged)


def _validate_analysis_settings(settings, error_type):
    if settings["strategy"] not in {"복합 전략", "추세 돌파", "눌림목"}:
        raise error_type("지원하지 않는 매매 전략입니다.")
    if type(settings["budget_krw"]) is not int or not 100_000 <= settings["budget_krw"] <= 100_000_000:
        raise error_type("종목별 매수 한도는 10만~1억 원 범위의 정수여야 합니다.")
    for key, low, high in (("target_pct", 0.5, 30.0), ("stop_pct", 0.5, 20.0)):
        value = settings[key]
        if type(value) not in (int, float) or not low <= value <= high:
            raise error_type(f"{key} 설정값이 허용 범위를 벗어났습니다.")


def _validate_risk_settings(settings, error_type):
    integer_ranges = {
        "max_positions": (1, 20),
        "max_total_exposure_krw": (100_000, 100_000_000),
        "max_daily_loss_krw": (0, 100_000_000),
    }
    for key, (minimum, maximum) in integer_ranges.items():
        value = settings[key]
        if type(value) is not int or not minimum <= value <= maximum:
            raise error_type(f"{key} 설정값이 허용 범위를 벗어났습니다.")


def load_analysis_reports(path):
    target = Path(path)
    if not target.exists():
        return []
    try:
        reports = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"분석 리포트 파일을 읽을 수 없습니다: {target}") from exc
    if not isinstance(reports, list) or any(not isinstance(report, dict) for report in reports):
        raise RuntimeError(f"분석 리포트 파일 형식이 올바르지 않습니다: {target}")
    return reports


def append_analysis_report(path, report):
    if not isinstance(report, dict) or not report.get("analysis_id") or not report.get("analyzed_at"):
        raise ValueError("분석 리포트에는 고유 ID와 분석 시각이 필요합니다.")
    reports = load_analysis_reports(path)
    reports.append(report)
    _write_json_atomically(Path(path), reports[-ANALYSIS_REPORT_LIMIT:])


def _write_json_atomically(target, value):
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    try:
        temporary.write_text(
            json.dumps(value, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(temporary, target)
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
