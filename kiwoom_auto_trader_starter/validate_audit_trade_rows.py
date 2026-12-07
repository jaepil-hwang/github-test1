
import ast
import math
from pathlib import Path

import pandas as pd

SOURCE = Path(__file__).with_name(
    "app_kiwoom_management_v110_legacy_code_duplicate_registration_guard.py"
)
FUNCTION_NAME = "audit_trade_rows"

# 원본 소스는 읽기만 하고, 검증 대상 함수만 추출합니다.
source_text = SOURCE.read_text(encoding="utf-8-sig")
tree = ast.parse(source_text, filename=str(SOURCE))

function_node = next(
    (
        node for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name == FUNCTION_NAME
    ),
    None,
)

if function_node is None:
    raise RuntimeError(f"{FUNCTION_NAME} 함수를 찾지 못했습니다.")

if isinstance(function_node, ast.AsyncFunctionDef):
    raise RuntimeError("비동기 함수는 이 검증 스크립트에서 지원하지 않습니다.")

isolated_module = ast.Module(body=[function_node], type_ignores=[])
ast.fix_missing_locations(isolated_module)

namespace = {"pd": pd}
exec(compile(isolated_module, str(SOURCE), "exec"), namespace)
audit_trade_rows = namespace[FUNCTION_NAME]

BASE = {
    "종목명": "가상종목",
    "종목코드": "000000",
    "매수일": "2026-01-01",
    "매도일": "2026-01-02",
    "매수가격(원)": 1000,
    "매도가격(원)": 1100,
    "매수수량": 1,
    "손익(원)": 100,
    "수익률(%)": 10.00,
}

cases = [
    ("정상 수익 거래", {}, "정상"),
    (
        "정상 손실 거래",
        {"매도가격(원)": 900, "손익(원)": -100, "수익률(%)": -10.00},
        "정상",
    ),
    ("손익 누락", {"손익(원)": None}, "확인 필요"),
    ("수익률 누락", {"수익률(%)": None}, "확인 필요"),
    ("가격 NaN", {"매수가격(원)": float("nan")}, "확인 필요"),
    ("손익 무한대", {"손익(원)": float("inf")}, "확인 필요"),
    ("매수가 0", {"매수가격(원)": 0}, "확인 필요"),
    ("매도가 음수", {"매도가격(원)": -10}, "확인 필요"),
    ("수량 0", {"매수수량": 0}, "확인 필요"),
    ("수량 음수", {"매수수량": -1}, "확인 필요"),
    ("소수 수량", {"매수수량": 1.5}, "확인 필요"),
    ("손익 불일치", {"손익(원)": 999}, "확인 필요"),
    ("수익률 불일치", {"수익률(%)": 5.00}, "확인 필요"),
    (
        "손익·수익률 모두 불일치",
        {"손익(원)": 999, "수익률(%)": 5.00},
        "확인 필요",
    ),
]

failed = []

for name, changes, expected in cases:
    trade = BASE.copy()
    trade.update(changes)

    try:
        result = audit_trade_rows([trade])
        actual = result.iloc[0]["검증 결과"]

        if actual != expected:
            failed.append(
                f"{name}: 기대={expected}, 실제={actual}"
            )
            print(f"[FAIL] {name}: 기대={expected}, 실제={actual}")
        else:
            print(f"[PASS] {name}: {actual}")

    except Exception as exc:
        failed.append(f"{name}: 예외 {type(exc).__name__}: {exc}")
        print(f"[FAIL] {name}: {type(exc).__name__}: {exc}")

# 빈 입력도 확인합니다.
try:
    empty_result = audit_trade_rows([])
    expected_columns = [
        "종목명", "종목코드", "매수일", "매도일",
        "검증 결과", "확인 사유",
        "손익 계산 차이(원)", "수익률 계산 차이(%)",
    ]
    if empty_result.empty and list(empty_result.columns) == expected_columns:
        print("[PASS] 빈 거래 목록")
    else:
        failed.append("빈 거래 목록: 반환 결과 또는 컬럼 불일치")
        print("[FAIL] 빈 거래 목록")
except Exception as exc:
    failed.append(f"빈 거래 목록: {type(exc).__name__}: {exc}")
    print(f"[FAIL] 빈 거래 목록: {type(exc).__name__}: {exc}")

print()
print(f"검증 건수: {len(cases) + 1}")
print(f"실패 건수: {len(failed)}")

if failed:
    print("결과: 확인 필요")
    for item in failed:
        print(" -", item)
    raise SystemExit(1)

print("결과: 모든 경계 사례 통과")
