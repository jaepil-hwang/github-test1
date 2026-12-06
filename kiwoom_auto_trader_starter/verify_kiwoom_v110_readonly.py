from __future__ import annotations
import ast
import math
from pathlib import Path

SOURCE = Path(__file__).with_name(
    "app_kiwoom_management_v110_legacy_code_duplicate_registration_guard.py"
)


def report(status, name, detail):
    print(f"[{status}] {name}: {detail}")


def main():
    failures = 0

    if not SOURCE.is_file():
        report("FAIL", "소스 파일", f"찾을 수 없음: {SOURCE.name}")
        return 2

    try:
        source_text = SOURCE.read_text(encoding="utf-8-sig")
        compile(source_text, str(SOURCE), "exec")
        tree = ast.parse(source_text, filename=str(SOURCE))
        report("PASS", "Python 문법", "컴파일 및 AST 파싱 성공. 소스 미실행")
    except Exception as exc:
        report("FAIL", "Python 문법", f"{type(exc).__name__}: {exc}")
        return 1

    funcs = {
        node.name: node for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }

    for name in ("backtest_history", "audit_trade_rows"):
        if name in funcs:
            report("PASS", name, f"{funcs[name].lineno}행에서 정의 확인")
        else:
            report("FAIL", name, "함수 정의를 찾지 못함")
            failures += 1

    bt = funcs.get("backtest_history")
    if bt is not None:
        lines = source_text.splitlines()
        bt_text = "\n".join(
            lines[bt.lineno - 1:(bt.end_lineno or bt.lineno)]
        )
        checks = [
            ("검토 대기 상태", "review_pending" in bt_text),
            ("잘못된 OHLC 데이터 가드", "_invalid_ohlc" in bt_text),
            ("최종 종가 양수 검증",
             'last["close"] > 0' in bt_text
             or "last['close'] > 0" in bt_text),
            ("최종 청산 보류 분기", "review_pending = True" in bt_text),
            ("매수 지표 결측 확인",
             'pd.notna(prev["macd"])' in bt_text
             or "pd.notna(prev['macd'])" in bt_text),
        ]
        for label, ok in checks:
            report(
                "PASS" if ok else "REVIEW",
                label,
                "소스 패턴 확인(동작 검증은 아님)"
                if ok else "정적 패턴 미확인. 추가 검토 필요"
            )
            if not ok:
                failures += 1

    fixtures = [
        ("가상 이익 거래", 100.0, 110.0, 10, 100, 10.0),
        ("가상 손실 거래", 100.0, 90.0, 10, -100, -10.0),
    ]

    for label, entry, exit_price, shares, expected_pnl, expected_return in fixtures:
        pnl = round((exit_price - entry) * shares)
        ret = round((exit_price / entry - 1) * 100, 2)
        ok = pnl == expected_pnl and ret == expected_return
        report(
            "PASS" if ok else "FAIL",
            label,
            f"손익 {pnl}원, 수익률 {ret:.2f}% (가상 데이터)"
        )
        if not ok:
            failures += 1

    report(
        "REVIEW",
        "동일 일봉 익절·손절 동시 충족",
        "체결 우선순위와 실제 전략 동작은 별도 테스트 필요"
    )
    report(
        "REVIEW",
        "결측 OHLC 및 횡보 전략 보유 상태",
        "모든 경계 사례의 동작은 아직 검증하지 않음"
    )
    report(
        "PASS",
        "거래 데이터 보호 범위",
        "이 도구는 data 폴더 및 거래 이력 파일에 접근하지 않음"
    )

    print(
        f"\n요약: 정적/가상 검사 실패 {failures}건. "
        "REVIEW 항목은 미검증 상태입니다. "
        "앱과 백테스트는 실행하지 않았습니다."
    )
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
