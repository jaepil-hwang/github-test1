import json
import os
from pathlib import Path


def default_watchlist():
    """Start empty; never imply that sample symbols are trading recommendations."""
    return []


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
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    try:
        temporary.write_text(
            json.dumps(items, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(temporary, target)
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
