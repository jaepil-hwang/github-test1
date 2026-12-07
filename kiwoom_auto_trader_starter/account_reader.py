"""Read-only Kiwoom mock account reader.

This module deliberately returns a partial state only. It reads holdings,
open orders, and broker-reported orderable cash, but does not construct an
AccountSnapshot: today's complete P&L still needs verified account data before
the order gate can be opened.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import time
from typing import Any
from zoneinfo import ZoneInfo

import requests


MOCK_BASE_URL = "https://mockapi.kiwoom.com"
ACCOUNT_PATH = "/api/dostk/acnt"


class AccountReadError(RuntimeError):
    """Broker account data was missing, inconsistent, or incomplete."""


@dataclass(frozen=True)
class PartialAccountState:
    observed_at: datetime
    holdings: dict[str, dict[str, int]]
    pending_orders: tuple[dict[str, Any], ...]
    available_cash_krw: int | None
    daily_pnl_krw: int | None
    complete: bool = False
    omitted_empty_lists: tuple[str, ...] = ()
    incomplete_reasons: tuple[str, ...] = ()


class KiwoomMockAccountReader:
    """Fetch KRX holdings and all open-order pages from Kiwoom mock REST."""

    def __init__(self, token: str, timeout_seconds: int = 15, max_pages: int = 20, session=None):
        if not str(token).strip():
            raise AccountReadError("키움 접근 토큰이 없습니다.")
        if type(timeout_seconds) is not int or timeout_seconds < 1:
            raise ValueError("timeout_seconds must be a positive integer")
        if type(max_pages) is not int or max_pages < 1:
            raise ValueError("max_pages must be a positive integer")
        self.token = token.strip()
        self.timeout_seconds = timeout_seconds
        self.max_pages = max_pages
        self.session = session or requests
        self._last_request_monotonic = 0.0
        self._omitted_empty_lists: list[str] = []

    def _post_page(self, api_id: str, body: dict[str, str], cont_yn: str, next_key: str):
        # Both read TRs are limited to at most one call per second in the guide.
        elapsed = time.monotonic() - self._last_request_monotonic
        if elapsed < 1.05:
            time.sleep(1.05 - elapsed)
        headers = {
            "Content-Type": "application/json;charset=UTF-8",
            "authorization": f"Bearer {self.token}",
            "api-id": api_id,
            "cont-yn": cont_yn,
            "next-key": next_key,
        }
        response = self.session.post(
            f"{MOCK_BASE_URL}{ACCOUNT_PATH}", headers=headers, json=body,
            timeout=self.timeout_seconds,
        )
        self._last_request_monotonic = time.monotonic()
        response.raise_for_status()
        try:
            payload = response.json()
        except ValueError as exc:
            raise AccountReadError(f"{api_id} 응답이 JSON이 아닙니다.") from exc
        if not isinstance(payload, dict) or str(payload.get("return_code")) != "0":
            message = payload.get("return_msg", "응답 필드 누락") if isinstance(payload, dict) else "비객체 응답"
            raise AccountReadError(f"{api_id} 조회 실패: {message}")
        response_cont = str(response.headers.get("cont-yn", "N")).strip().upper()
        response_key = str(response.headers.get("next-key", "")).strip()
        if response_cont not in {"Y", "N"}:
            raise AccountReadError(f"{api_id} 연속조회 표시가 올바르지 않습니다.")
        if response_cont == "Y" and not response_key:
            raise AccountReadError(f"{api_id} 다음 페이지 키가 누락되었습니다.")
        return payload, response_cont, response_key

    def _fetch_all(self, api_id: str, body: dict[str, str], list_key: str) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        cont_yn, next_key = "N", ""
        for _ in range(self.max_pages):
            payload, cont_yn, next_key = self._post_page(api_id, body, cont_yn, next_key)
            page_rows = payload.get(list_key)
            if page_rows is None and not rows and cont_yn == "N":
                # These response lists are optional. An omitted list on a
                # successful first/final page is exposed as an unconfirmed
                # empty result, and the snapshot remains incomplete.
                self._omitted_empty_lists.append(list_key)
                return []
            if not isinstance(page_rows, list):
                raise AccountReadError(f"{api_id} 응답에 {list_key} 목록이 없거나 형식이 다릅니다.")
            if any(not isinstance(row, dict) for row in page_rows):
                raise AccountReadError(f"{api_id} 응답에 객체가 아닌 목록 항목이 있습니다.")
            rows.extend(page_rows)
            if cont_yn == "N":
                return rows
        raise AccountReadError(f"{api_id} 연속조회가 {self.max_pages}페이지 안에 끝나지 않았습니다.")

    def _fetch_orderable_cash(self) -> int:
        """Read kt00001's 100%-margin cash-only order limit without enabling orders."""
        values: list[int] = []
        cont_yn, next_key = "N", ""
        for _ in range(self.max_pages):
            payload, cont_yn, next_key = self._post_page(
                "kt00001", {"qry_tp": "2"}, cont_yn, next_key
            )
            values.append(
                _number(payload.get("100stk_ord_alow_amt"), "현금 100% 주문가능금액", allow_zero=True)
            )
            if cont_yn == "N":
                if len(set(values)) != 1:
                    raise AccountReadError("예수금 연속조회 페이지의 현금 주문가능금액이 서로 다릅니다.")
                return values[0]
        raise AccountReadError(f"kt00001 연속조회가 {self.max_pages}페이지 안에 끝나지 않았습니다.")

    def _fetch_daily_pnl(self) -> int:
        """Read today's account return detail; this remains a display-only value until mock-verified."""
        today = datetime.now(ZoneInfo("Asia/Seoul")).strftime("%Y%m%d")
        values: list[int] = []
        cont_yn, next_key = "N", ""
        for _ in range(self.max_pages):
            payload, cont_yn, next_key = self._post_page(
                "kt00016", {"fr_dt": today, "to_dt": today}, cont_yn, next_key
            )
            values.append(_number(payload.get("evltv_prft"), "당일 평가손익", allow_zero=True, allow_signed=True))
            if cont_yn == "N":
                if len(set(values)) != 1:
                    raise AccountReadError("당일 손익 연속조회 페이지의 평가손익이 서로 다릅니다.")
                return values[0]
        raise AccountReadError(f"kt00016 연속조회가 {self.max_pages}페이지 안에 끝나지 않았습니다.")

    def fetch(self) -> PartialAccountState:
        self._omitted_empty_lists = []
        holding_rows = self._fetch_all(
            "kt00018", {"qry_tp": "2", "dmst_stex_tp": "KRX"}, "acnt_evlt_remn_indv_tot"
        )
        order_rows = self._fetch_all(
            "ka10075", {"all_stk_tp": "0", "trde_tp": "0", "stex_tp": "1"}, "oso"
        )
        incomplete_reasons: list[str] = []
        try:
            available_cash = self._fetch_orderable_cash()
        except (AccountReadError, requests.RequestException) as exc:
            available_cash = None
            incomplete_reasons.append(f"현금 100% 주문가능금액 조회 불가: {exc}")
        incomplete_reasons.append(
            "kt00016 평가손익의 모의 계좌 기준을 확인하기 전까지 주문 위험 계산에 사용할 수 없음"
        )
        try:
            daily_pnl = self._fetch_daily_pnl()
        except (AccountReadError, requests.RequestException) as exc:
            # A missing/temporarily unavailable P&L TR must not hide the other
            # independently fetched account data. The state remains incomplete.
            daily_pnl = None
            incomplete_reasons.append(f"당일 평가손익 조회 불가: {exc}")
        if self._omitted_empty_lists:
            incomplete_reasons.append(
                "선택 배열 생략으로 보유·미체결 빈 목록 여부를 확인할 수 없음"
            )
        holdings = self._parse_holdings(holding_rows)
        pending_orders = self._parse_open_orders(order_rows)
        return PartialAccountState(
            observed_at=datetime.now(timezone.utc),
            holdings=holdings,
            pending_orders=tuple(pending_orders),
            available_cash_krw=available_cash,
            daily_pnl_krw=daily_pnl,
            omitted_empty_lists=tuple(self._omitted_empty_lists),
            incomplete_reasons=tuple(incomplete_reasons),
        )

    @staticmethod
    def _parse_holdings(rows: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
        holdings: dict[str, dict[str, int]] = {}
        for row in rows:
            symbol = _symbol(row.get("stk_cd"))
            if row.get("crd_tp") != "00":
                raise AccountReadError(f"현금 보유가 아닌 종목({symbol})이 있어 계좌 상태를 사용할 수 없습니다.")
            quantity = _number(row.get("rmnd_qty"), "보유수량", allow_zero=True)
            available = _number(row.get("trde_able_qty"), "매매가능수량", allow_zero=True)
            average = _number(row.get("pur_pric"), "매입가", allow_zero=True)
            mark = abs(_number(row.get("cur_prc"), "현재가", allow_zero=True, allow_signed=True))
            if available > quantity or (quantity > 0 and (average <= 0 or mark <= 0)):
                raise AccountReadError(f"보유 종목({symbol}) 수량 또는 가격 값이 일치하지 않습니다.")
            if symbol in holdings:
                # The individual-balance TR may return multiple lots for one code.
                prior = holdings[symbol]
                total = prior["quantity"] + quantity
                weighted_average = (
                    (prior["quantity"] * prior["average_price_krw"] + quantity * average) // total
                    if total else 0
                )
                if prior["mark_price_krw"] != mark:
                    raise AccountReadError(f"중복 보유({symbol})의 현재가가 서로 다릅니다.")
                holdings[symbol] = {
                    "quantity": total,
                    "available_quantity": prior["available_quantity"] + available,
                    "average_price_krw": weighted_average,
                    "mark_price_krw": mark,
                }
            else:
                holdings[symbol] = {
                    "quantity": quantity,
                    "available_quantity": available,
                    "average_price_krw": average,
                    "mark_price_krw": mark,
                }
        return holdings

    @staticmethod
    def _parse_open_orders(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        orders = []
        for row in rows:
            symbol = _symbol(row.get("stk_cd"))
            side_text = str(row.get("io_tp_nm", "")).replace("+", "").replace("-", "").strip()
            if "매수" in side_text:
                side = "BUY"
            elif "매도" in side_text:
                side = "SELL"
            else:
                raise AccountReadError(f"미체결 주문({symbol})의 매수·매도 구분을 확인할 수 없습니다.")
            order_number = str(row.get("ord_no", "")).strip()
            if not order_number:
                raise AccountReadError(f"미체결 주문({symbol})에 주문번호가 없습니다.")
            ordered = _number(row.get("ord_qty"), "주문수량")
            remaining = _number(row.get("oso_qty"), "미체결수량", allow_zero=True)
            price = abs(_number(row.get("ord_pric"), "주문가격", allow_zero=True, allow_signed=True))
            raw_cumulative_amount = row.get("cntr_tot_amt")
            cumulative_amount = (
                _number(raw_cumulative_amount, "누적 체결 금액", allow_zero=True)
                if raw_cumulative_amount not in (None, "") else None
            )
            if remaining <= 0 or remaining > ordered:
                # A zero remainder should not be listed as open; fail closed on a stale/mixed response.
                raise AccountReadError(f"미체결 주문({order_number})의 주문 수량과 잔량이 일치하지 않습니다.")
            if side == "BUY" and price <= 0:
                raise AccountReadError(f"미체결 매수({order_number})의 금액 한도를 계산할 수 없습니다.")
            orders.append({
                "order_number": order_number,
                "symbol": symbol,
                "side": side,
                "order_status": str(row.get("ord_stt", "")).strip(),
                "ordered_quantity": ordered,
                "filled_quantity": ordered - remaining,
                "remaining_quantity": remaining,
                "price_krw": price,
                "cumulative_filled_value_krw": cumulative_amount,
                "remaining_value_krw": remaining * price if side == "BUY" else 0,
            })
        return orders


def _symbol(value: Any) -> str:
    symbol = str(value or "").strip().upper()
    if symbol.startswith("A") and len(symbol) == 7:
        symbol = symbol[1:]
    if len(symbol) != 6 or not symbol.isdigit():
        raise AccountReadError("키움 계좌 응답에 유효한 6자리 종목코드가 없습니다.")
    return symbol


def _number(value: Any, label: str, allow_zero: bool = False, allow_signed: bool = False) -> int:
    text = str(value if value is not None else "").strip().replace(",", "")
    if not text or not text.lstrip("+-").isdigit():
        raise AccountReadError(f"{label} 숫자 필드가 누락되었거나 형식이 잘못되었습니다.")
    number = int(text)
    if number < 0 and not allow_signed:
        raise AccountReadError(f"{label}가 음수입니다.")
    if not allow_zero and number == 0:
        raise AccountReadError(f"{label}가 0입니다.")
    return number
