# -*- coding: utf-8 -*-
"""
거래 데이터 무결성 검증 함수의 결과·사유·계산 차이를 확인합니다.
전체 앱은 실행하지 않으며, AST에서 audit_trade_rows 함수만 추출해
메모리상의 가상 데이터로 검사합니다.
"""

import ast
from pathlib import Path

import pandas as pd


SOURCE_FILE = Path(__file__).with_name(
    "app_kiwoom_management_v110_legacy_code_duplicate_registration_guard.py"
)


def load_audit_function():
    """원본 파일에서 대상 함수만 추출합니다. 원본 코드는 실행하지 않습니다."""
    if not SOURCE_FILE.exists():
        raise FileNotFoundError(
            f"원본 파일을 찾을 수 없습니다: {SOURCE_FILE.resolve()}"
        )

    source_text = SOURCE_FILE.read_text(encoding="utf-8-sig")
    tree = ast.parse(source_text, filename=str(SOURCE_FILE))

    function_node = next(
        (
            node
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == "audit_trade_rows"
        ),
        None,
    )

    if function_node is None:
        raise ValueError("원본 파일에서 audit_trade_rows 함수를 찾지 못했습니다.")

    if isinstance(function_node, ast.AsyncFunctionDef):
        raise TypeError("예상하지 못한 비동기 함수입니다.")

    isolated_tree = ast.Module(
        body=[function_node],
        type_ignores=[],
    )
    ast.fix_missing_locations(isolated_tree)

    # 대상 함수만 격리 실행합니다. 앱 전체나 거래 처리 코드는 실행하지 않습니다.
    namespace = {"pd": pd}
    compiled = compile(
        isolated_tree,
        filename=str(SOURCE_FILE),
        mode="exec",
    )
    exec(compiled, namespace)

    return namespace["audit_trade_rows"]


BASE_TRADE = {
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


def make_trade(**overrides):
    trade = BASE_TRADE.copy()
    trade.update(overrides)
    return trade


def same_value(actual, expected):
    """None은 DataFrame에서 NaN으로 바뀔 수 있으므로 별도로 비교합니다."""
    if expected is None:
        return bool(pd.isna(actual))

    if isinstance(expected, (int, float)) and not isinstance(expected, bool):
        if pd.isna(actual):
            return False
        return abs(float(actual) - float(expected)) < 1e-9

    return actual == expected


def main():
    audit_trade_rows = load_audit_function()

    cases = [
        {
            "name": "정상 거래",
            "trade": make_trade(),
            "result": "정상",
            "reason": "가격·수량 기준 계산 일치(수익률 반올림 오차 허용)",
            "pnl_diff": 0,
            "return_diff": 0.0,
        },
        {
            "name": "손익만 불일치",
            "trade": make_trade(**{"손익(원)": 999}),
            "result": "확인 필요",
            "reason": "기록 손익이 매수·매도가격 및 수량 기준 계산값과 불일치",
            "pnl_diff": 899,
            "return_diff": 0.0,
        },
        {
            "name": "수익률만 불일치",
            "trade": make_trade(**{"수익률(%)": 5.00}),
            "result": "확인 필요",
            "reason": "기록 수익률이 가격 기준 계산값과 불일치",
            "pnl_diff": 0,
            "return_diff": -5.0,
        },
        {
            "name": "손익과 수익률 모두 불일치",
            "trade": make_trade(**{"손익(원)": 999, "수익률(%)": 5.00}),
            "result": "확인 필요",
            "reason": "기록 손익 및 수익률이 가격 기준 계산값과 불일치",
            "pnl_diff": 899,
            "return_diff": -5.0,
        },
        {
            "name": "손익 누락",
            "trade": make_trade(**{"손익(원)": None}),
            "result": "확인 필요",
            "reason": "누락 또는 유효하지 않은 값: 기록 손익",
            "pnl_diff": None,
            "return_diff": 0.0,
        },
        {
            "name": "수익률 누락",
            "trade": make_trade(**{"수익률(%)": None}),
            "result": "확인 필요",
            "reason": "누락 또는 유효하지 않은 값: 기록 수익률",
            "pnl_diff": 0,
            "return_diff": None,
        },
        {
            "name": "매수가격 0",
            "trade": make_trade(**{"매수가격(원)": 0}),
            "result": "확인 필요",
            "reason": "누락 또는 유효하지 않은 값: 매수가격",
            "pnl_diff": None,
            "return_diff": None,
        },
        {
            "name": "수량 소수",
            "trade": make_trade(**{"매수수량": 1.5}),
            "result": "확인 필요",
            "reason": "누락 또는 유효하지 않은 값: 매수수량(양의 정수 필요)",
            "pnl_diff": None,
            "return_diff": None,
        },
        {
            "name": "허용되는 수익률 반올림 오차 0.01%p",
            "trade": make_trade(**{"수익률(%)": 10.01}),
            "result": "정상",
            "reason": "가격·수량 기준 계산 일치(수익률 반올림 오차 허용)",
            "pnl_diff": 0,
            "return_diff": 0.01,
        },
        {
            "name": "허용 범위를 넘는 수익률 오차 0.02%p",
            "trade": make_trade(**{"수익률(%)": 10.02}),
            "result": "확인 필요",
            "reason": "기록 수익률이 가격 기준 계산값과 불일치",
            "pnl_diff": 0,
            "return_diff": 0.02,
        },
    ]

    passed = 0
    failed = 0

    for case in cases:
        try:
            result_df = audit_trade_rows([case["trade"]])

            if len(result_df) != 1:
                raise AssertionError(
                    f"결과 행 개수 오류: 기대 1, 실제 {len(result_df)}"
                )

            row = result_df.iloc[0]
            checks = {
                "검증 결과": same_value(row["검증 결과"], case["result"]),
                "확인 사유": same_value(row["확인 사유"], case["reason"]),
                "손익 계산 차이": same_value(
                    row["손익 계산 차이(원)"], case["pnl_diff"]
                ),
                "수익률 계산 차이": same_value(
                    row["수익률 계산 차이(%)"], case["return_diff"]
                ),
            }

            failed_fields = [
                field for field, passed_field in checks.items() if not passed_field
            ]

            if failed_fields:
                failed += 1
                print(
                    f"[FAIL] {case['name']}: "
                    f"불일치 항목 = {', '.join(failed_fields)}"
                )
                print(
                    f"       실제 결과={row['검증 결과']}, "
                    f"실제 사유={row['확인 사유']}"
                )
                print(
                    f"       실제 손익 차이={row['손익 계산 차이(원)']}, "
                    f"실제 수익률 차이={row['수익률 계산 차이(%)']}"
                )
            else:
                passed += 1
                print(f"[PASS] {case['name']}")

        except Exception as exc:
            failed += 1
            print(f"[FAIL] {case['name']}: 예외 발생 - {exc}")

    # 빈 거래 목록은 열 구조를 유지하면서 0행이어야 합니다.
    try:
        empty_df = audit_trade_rows([])
        expected_columns = [
            "종목명",
            "종목코드",
            "매수일",
            "매도일",
            "검증 결과",
            "확인 사유",
            "손익 계산 차이(원)",
            "수익률 계산 차이(%)",
        ]

        if len(empty_df) == 0 and list(empty_df.columns) == expected_columns:
            passed += 1
            print("[PASS] 빈 거래 목록 및 결과 열 구조")
        else:
            failed += 1
            print("[FAIL] 빈 거래 목록 및 결과 열 구조")
            print(f"       실제 행 개수={len(empty_df)}")
            print(f"       실제 열={list(empty_df.columns)}")
    except Exception as exc:
        failed += 1
        print(f"[FAIL] 빈 거래 목록 검사: 예외 발생 - {exc}")

    print()
    print(f"검증 건수: {passed + failed}")
    print(f"통과 건수: {passed}")
    print(f"실패 건수: {failed}")
    print("결과: " + ("모든 일관성 검사 통과" if failed == 0 else "실패 항목 확인 필요"))


if __name__ == "__main__":
    main()
