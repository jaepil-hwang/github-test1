"""Fail-closed order policy and mock-only Kiwoom order gateway.

No order is sent by importing this module. Production routing is intentionally
not implemented in this stage; the next rollout gate is mock account-state and
fill reconciliation before any live execution support is enabled.
"""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Mapping

import requests


MOCK_BASE_URL = "https://mockapi.kiwoom.com"
ORDER_PATH = "/api/dostk/ordr"
ORDER_API_IDS = {"BUY": "kt10000", "SELL": "kt10001"}


class OrderRejected(ValueError):
    """The order did not pass a local risk or validation check."""


class OrderState(str, Enum):
    SUBMITTING = "SUBMITTING"
    ACCEPTED = "ACCEPTED"
    PARTIALLY_FILLED = "PARTIALLY_FILLED"
    FILLED = "FILLED"
    CANCELLED = "CANCELLED"
    REJECTED = "REJECTED"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class Holding:
    quantity: int
    average_price_krw: int
    mark_price_krw: int
    pending_sell_quantity: int = 0


@dataclass(frozen=True)
class AccountSnapshot:
    """Fresh broker-derived state; never populate from UI-only or partial data.

    ``complete`` must be true only after cash, holdings, all pages of open orders,
    and today's realized/unrealized P&L were fetched and validated successfully.
    The REST account reader is deliberately not enabled until those response
    schemas are verified against Kiwoom's current official guide.
    """

    observed_at: datetime
    available_cash_krw: int
    holdings: Mapping[str, Holding]
    pending_buy_values_krw: Mapping[str, int]
    daily_pnl_krw: int
    complete: bool = False


@dataclass(frozen=True)
class OrderPolicy:
    enabled: bool = False
    environment: str = "mock"
    max_positions: int = 1
    max_total_exposure_krw: int = 1_000_000
    max_daily_loss_krw: int = 30_000
    max_snapshot_age_seconds: int = 60
    allow_margin: bool = False


@dataclass(frozen=True)
class OrderIntent:
    signal_id: str
    symbol: str
    side: str
    quantity: int
    price_type: str
    limit_price_krw: int | None
    reason: str

    @property
    def idempotency_key(self) -> str:
        # A changed budget or price must not turn the same signal into a new order.
        source = f"{self.signal_id}|{self.symbol}|{self.side}"
        return hashlib.sha256(source.encode("utf-8")).hexdigest()


def build_entry_intent(signal: Mapping, budget_krw: int, analysis_id: str | None = None) -> OrderIntent:
    """Convert a stored buy candidate to a limit order at its reference price."""
    if signal.get("참고 의견") != "매수 신호 후보":
        raise OrderRejected("현재 전략 조건을 만족한 매수 후보가 아닙니다.")
    symbol = _normalize_symbol(signal.get("종목코드"))
    price = _positive_int(signal.get("매수가 참고(원)"), "참고 매수가")
    if type(budget_krw) is not int or budget_krw <= 0:
        raise OrderRejected("종목별 매수 예산은 양의 정수여야 합니다.")
    quantity = budget_krw // price
    if quantity <= 0:
        raise OrderRejected("매수 예산이 한 주 가격보다 작습니다.")
    signal_id = str(analysis_id or signal.get("analysis_id") or signal.get("signal_id") or "").strip()
    signal_date = str(signal.get("기준일") or "").strip()
    if not signal_id or not signal_date:
        raise OrderRejected("분석 ID와 기준일이 없는 신호는 주문할 수 없습니다.")
    return OrderIntent(
        signal_id=f"{signal_id}:{signal_date}",
        symbol=symbol,
        side="BUY",
        quantity=quantity,
        price_type="LIMIT",
        limit_price_krw=price,
        reason="저장된 규칙 기반 매수 후보",
    )


def build_exit_intent(symbol: str, quantity: int, reason: str, signal_id: str) -> OrderIntent:
    """Build a market exit after an external quote monitor detects target/stop."""
    if type(quantity) is not int or quantity <= 0:
        raise OrderRejected("매도 수량은 양의 정수여야 합니다.")
    if not str(signal_id).strip() or not str(reason).strip():
        raise OrderRejected("매도 신호 ID와 사유가 필요합니다.")
    return OrderIntent(
        signal_id=str(signal_id),
        symbol=_normalize_symbol(symbol),
        side="SELL",
        quantity=quantity,
        price_type="MARKET",
        limit_price_krw=None,
        reason=str(reason),
    )


def target_stop_trigger(mark_price_krw: int, average_price_krw: int, target_pct: float, stop_pct: float) -> str | None:
    """Return an exit reason; a market sell can execute beyond the stop threshold."""
    mark = _positive_int(mark_price_krw, "현재가")
    entry = _positive_int(average_price_krw, "평균 매입가")
    if not math.isfinite(target_pct) or not math.isfinite(stop_pct) or target_pct <= 0 or stop_pct <= 0:
        raise OrderRejected("목표·손절 비율은 양수여야 합니다.")
    if mark <= entry * (1 - stop_pct / 100):
        return "손절 기준 도달"
    if mark >= entry * (1 + target_pct / 100):
        return "익절 기준 도달"
    return None


def validate_order(intent: OrderIntent, policy: OrderPolicy, account: AccountSnapshot, now: datetime | None = None) -> None:
    """Raise OrderRejected unless a fresh broker snapshot supports the order."""
    if not policy.enabled:
        raise OrderRejected("자동 주문이 비활성화되어 있습니다.")
    if policy.environment != "mock":
        raise OrderRejected("이 단계의 주문 게이트웨이는 키움 모의투자만 지원합니다.")
    if policy.allow_margin:
        raise OrderRejected("신용·미수 주문은 지원하지 않습니다.")
    if (type(policy.max_positions) is not int or policy.max_positions < 1
            or type(policy.max_total_exposure_krw) is not int or policy.max_total_exposure_krw <= 0
            or type(policy.max_daily_loss_krw) is not int or policy.max_daily_loss_krw < 0
            or type(policy.max_snapshot_age_seconds) is not int or policy.max_snapshot_age_seconds < 1):
        raise OrderRejected("위험 한도 설정값이 유효하지 않습니다.")
    if intent.side not in ORDER_API_IDS or intent.price_type not in {"LIMIT", "MARKET"}:
        raise OrderRejected("지원하지 않는 주문 유형입니다.")
    if not intent.signal_id.strip() or not intent.reason.strip() or _normalize_symbol(intent.symbol) != intent.symbol:
        raise OrderRejected("주문 신호·사유·종목코드가 올바르지 않습니다.")
    if (intent.side, intent.price_type) not in {("BUY", "LIMIT"), ("SELL", "MARKET")}:
        raise OrderRejected("매수는 지정가, 청산 매도는 시장가만 지원합니다.")
    if type(intent.quantity) is not int or intent.quantity <= 0:
        raise OrderRejected("주문 수량은 양의 정수여야 합니다.")
    if intent.price_type == "LIMIT":
        _positive_int(intent.limit_price_krw, "지정가")
    elif intent.limit_price_krw is not None:
        raise OrderRejected("시장가 주문에는 지정가를 지정할 수 없습니다.")

    current_time = now or datetime.now(timezone.utc)
    observed_at = account.observed_at
    if account.complete is not True:
        raise OrderRejected("계좌·현금·보유·미체결·당일 손익 자료가 모두 검증되지 않아 주문을 중단합니다.")
    if observed_at.tzinfo is None or current_time.tzinfo is None:
        raise OrderRejected("계좌 스냅샷 시각은 시간대를 포함해야 합니다.")
    age_seconds = (current_time - observed_at).total_seconds()
    if age_seconds < 0 or age_seconds > policy.max_snapshot_age_seconds:
        raise OrderRejected("계좌·잔고 스냅샷이 없거나 오래되어 주문을 중단합니다.")
    if type(account.daily_pnl_krw) is not int:
        raise OrderRejected("당일 손익 스냅샷이 올바르지 않습니다.")
    if intent.side == "BUY" and account.daily_pnl_krw <= -policy.max_daily_loss_krw:
        raise OrderRejected("일일 손실 한도에 도달해 신규 매매를 중단합니다.")
    if type(account.available_cash_krw) is not int or account.available_cash_krw < 0 or any(
        type(item.quantity) is not int or type(item.average_price_krw) is not int or type(item.mark_price_krw) is not int
        or type(item.pending_sell_quantity) is not int
        or item.quantity < 0 or item.average_price_krw < 0 or item.mark_price_krw <= 0
        or item.pending_sell_quantity < 0 for item in account.holdings.values()
    ):
        raise OrderRejected("계좌 스냅샷의 현금·보유 데이터가 올바르지 않습니다.")
    if any(type(value) is not int or value < 0 for value in account.pending_buy_values_krw.values()):
        raise OrderRejected("미체결 매수금액 스냅샷이 올바르지 않습니다.")
    for symbol, holding_item in account.holdings.items():
        if _normalize_symbol(symbol) != symbol or holding_item.pending_sell_quantity > holding_item.quantity:
            raise OrderRejected("보유 종목코드 또는 매도 미체결 수량이 일치하지 않습니다.")
    for symbol, pending_value in account.pending_buy_values_krw.items():
        if _normalize_symbol(symbol) != symbol or type(pending_value) is not int:
            raise OrderRejected("미체결 매수 종목코드 또는 주문 금액이 올바르지 않습니다.")

    holding = account.holdings.get(intent.symbol)
    if intent.side == "BUY":
        if holding and holding.quantity > 0:
            raise OrderRejected("이미 보유한 종목은 추가 매수하지 않습니다.")
        if account.pending_buy_values_krw.get(intent.symbol, 0) > 0:
            raise OrderRejected("같은 종목에 미체결 매수 주문이 있습니다.")
        occupied = {code for code, item in account.holdings.items() if item.quantity > 0}
        occupied.update(code for code, value in account.pending_buy_values_krw.items() if value > 0)
        if len(occupied) >= policy.max_positions:
            raise OrderRejected("최대 보유 종목 수에 도달했습니다.")
        gross_exposure = sum(
            item.quantity * item.mark_price_krw for item in account.holdings.values()
        ) + sum(max(0, value) for value in account.pending_buy_values_krw.values())
        order_price = intent.limit_price_krw
        order_value = intent.quantity * order_price
        if gross_exposure + order_value > policy.max_total_exposure_krw:
            raise OrderRejected("총 투자 한도를 초과합니다.")
        if order_value > account.available_cash_krw:
            raise OrderRejected("주문 가능 현금이 부족합니다.")
    else:
        if not holding or intent.quantity > holding.quantity - holding.pending_sell_quantity:
            raise OrderRejected("매도 가능 보유 수량을 초과하거나 계좌 스냅샷에 종목이 없습니다.")


class OrderLedger:
    """SQLite idempotency ledger. SUBMITTING/UNKNOWN rows must be reconciled, never retried blindly."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS orders (
                    idempotency_key TEXT PRIMARY KEY,
                    signal_id TEXT NOT NULL,
                    symbol TEXT NOT NULL,
                    side TEXT NOT NULL,
                    quantity INTEGER NOT NULL,
                    price_type TEXT NOT NULL,
                    limit_price_krw INTEGER,
                    state TEXT NOT NULL,
                    order_number TEXT,
                    environment TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    response_json TEXT
                )"""
            )

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=30, isolation_level="IMMEDIATE")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def claim(self, intent: OrderIntent) -> bool:
        """Atomically reserve the single account order slot before network I/O."""
        timestamp = datetime.now(timezone.utc).isoformat()
        with self._connect() as db:
            # Serialize competing Streamlit sessions/workers before checking the
            # account-wide slot. A read-then-insert without this lock can race.
            db.execute("BEGIN IMMEDIATE")
            blocking = db.execute(
                "SELECT 1 FROM orders WHERE state NOT IN (?, ?, ?) LIMIT 1",
                (OrderState.FILLED.value, OrderState.CANCELLED.value, OrderState.REJECTED.value),
            ).fetchone()
            if blocking:
                return False
            cursor = db.execute(
                """INSERT OR IGNORE INTO orders
                   (idempotency_key, signal_id, symbol, side, quantity, price_type, limit_price_krw,
                    state, environment, reason, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (intent.idempotency_key, intent.signal_id, intent.symbol, intent.side,
                 intent.quantity, intent.price_type, intent.limit_price_krw,
                 OrderState.SUBMITTING.value, "mock", intent.reason, timestamp),
            )
            return cursor.rowcount == 1

    def set_state(self, intent: OrderIntent, state: OrderState, order_number: str | None = None, response: dict | None = None):
        timestamp = datetime.now(timezone.utc).isoformat()
        encoded = json.dumps(response, ensure_ascii=False) if response is not None else None
        allowed_transitions = {
            OrderState.SUBMITTING: {OrderState.ACCEPTED, OrderState.REJECTED, OrderState.UNKNOWN},
            OrderState.UNKNOWN: {
                OrderState.UNKNOWN, OrderState.ACCEPTED, OrderState.PARTIALLY_FILLED,
                OrderState.FILLED, OrderState.CANCELLED, OrderState.REJECTED,
            },
            OrderState.ACCEPTED: {
                OrderState.ACCEPTED, OrderState.PARTIALLY_FILLED, OrderState.FILLED,
                OrderState.CANCELLED, OrderState.REJECTED, OrderState.UNKNOWN,
            },
            OrderState.PARTIALLY_FILLED: {
                OrderState.PARTIALLY_FILLED, OrderState.FILLED,
                OrderState.CANCELLED, OrderState.UNKNOWN,
            },
            OrderState.FILLED: set(),
            OrderState.CANCELLED: set(),
            OrderState.REJECTED: set(),
        }
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT state FROM orders WHERE idempotency_key=?",
                (intent.idempotency_key,),
            ).fetchone()
            if row is None:
                raise RuntimeError("주문 원장을 갱신할 수 없습니다.")
            try:
                current_state = OrderState(row[0])
            except ValueError as exc:
                raise RuntimeError("주문 원장의 상태가 올바르지 않아 변경을 중단합니다.") from exc
            if state not in allowed_transitions[current_state]:
                raise RuntimeError(f"허용되지 않은 주문 상태 변경입니다: {current_state.value} -> {state.value}")
            cursor = db.execute(
                "UPDATE orders SET state=?, order_number=COALESCE(?, order_number), updated_at=?, response_json=COALESCE(?, response_json) WHERE idempotency_key=?",
                (state.value, order_number, timestamp, encoded, intent.idempotency_key),
            )
            if cursor.rowcount != 1:
                raise RuntimeError("주문 원장을 갱신할 수 없습니다.")

    def unresolved(self) -> list[dict]:
        """Return all non-terminal rows; corrupt/unknown states block new orders."""
        with self._connect() as db:
            db.row_factory = sqlite3.Row
            rows = db.execute(
                "SELECT * FROM orders WHERE state NOT IN (?, ?, ?) ORDER BY updated_at",
                (OrderState.FILLED.value, OrderState.CANCELLED.value, OrderState.REJECTED.value),
            ).fetchall()
        return [dict(row) for row in rows]


def reconcile_unresolved_orders(local_orders: list[dict], broker_open_orders: list[dict]) -> dict:
    """Compare ledger rows with a complete broker open-order response, without mutating either.

    An order missing from the open-order list is deliberately left unresolved:
    this view alone cannot distinguish a fill from a cancellation or rejection.
    """
    by_order_number: dict[str, list[dict]] = {}
    for order in broker_open_orders:
        number = str(order.get("order_number") or "").strip()
        if not number:
            raise OrderRejected("브로커 미체결 목록에 주문번호가 없어 대사를 중단합니다.")
        by_order_number.setdefault(number, []).append(order)

    rows = []
    matched_numbers = set()
    for local in local_orders:
        number = str(local.get("order_number") or "").strip()
        common = {
            "주문번호": number or "미상",
            "종목코드": local.get("symbol"),
            "방향": local.get("side"),
            "로컬 상태": local.get("state"),
            "대사 결과": "확인 필요",
        }
        if not number:
            common["대사 결과"] = "주문번호 불명 — 주문내역 조회 전 신규 주문 잠금 유지"
            rows.append(common)
            continue
        matches = by_order_number.get(number, [])
        if not matches:
            common["대사 결과"] = "미체결 목록에 없음 — 체결·취소·거절 확인 전 잠금 유지"
            rows.append(common)
            continue
        if len(matches) != 1:
            common["대사 결과"] = "브로커 주문번호 중복 — 수동 확인 필요"
            rows.append(common)
            continue

        broker = matches[0]
        matched_numbers.add(number)
        expected_price = local.get("limit_price_krw")
        identity_matches = (
            broker.get("symbol") == local.get("symbol")
            and broker.get("side") == local.get("side")
            and broker.get("ordered_quantity") == local.get("quantity")
            and (local.get("price_type") != "LIMIT" or broker.get("price_krw") == expected_price)
        )
        if not identity_matches:
            common["대사 결과"] = "종목·방향·수량·가격 불일치 — 자동 상태 변경 금지"
        elif broker.get("filled_quantity", 0) > 0:
            common["대사 결과"] = "부분 체결 미체결 상태 확인 — 신규 주문 잠금 유지"
        else:
            common["대사 결과"] = "미체결 상태 확인 — 신규 주문 잠금 유지"
        common["브로커 잔량"] = broker.get("remaining_quantity")
        common["브로커 누적 체결 수량"] = broker.get("filled_quantity")
        rows.append(common)

    broker_only = [
        order for number, orders in by_order_number.items()
        if number not in matched_numbers for order in orders
    ]
    return {"local_reconciliation": rows, "broker_only_orders": broker_only}


class KiwoomMockOrderGateway:
    """Sends a single, non-retrying order to the mock endpoint after local checks."""

    def __init__(self, ledger: OrderLedger, timeout_seconds: int = 15):
        self.ledger = ledger
        self.timeout_seconds = timeout_seconds

    def submit(self, intent: OrderIntent, policy: OrderPolicy, account: AccountSnapshot, token: str) -> dict:
        validate_order(intent, policy, account)
        if not str(token).strip():
            raise OrderRejected("키움 접근 토큰이 없습니다.")
        if self.ledger.unresolved():
            raise OrderRejected("미확정 주문이 있습니다. 미체결·체결내역을 대조하기 전에는 신규 주문을 막습니다.")
        if not self.ledger.claim(intent):
            if self.ledger.unresolved():
                raise OrderRejected("다른 주문이 처리 중입니다. 계좌 대사 전에는 신규 주문을 막습니다.")
            raise OrderRejected("동일 신호의 주문 요청을 이미 기록했습니다.")

        payload = {
            "dmst_stex_tp": "KRX",
            "stk_cd": intent.symbol,
            "ord_qty": str(intent.quantity),
            "ord_uv": str(intent.limit_price_krw) if intent.limit_price_krw is not None else "",
            "trde_tp": "0" if intent.price_type == "LIMIT" else "3",
            "cond_uv": "",
        }
        headers = {
            "Content-Type": "application/json;charset=UTF-8",
            "authorization": f"Bearer {token}",
            "cont-yn": "N",
            "next-key": "",
            "api-id": ORDER_API_IDS[intent.side],
        }
        try:
            response = requests.post(
                f"{MOCK_BASE_URL}{ORDER_PATH}", headers=headers, json=payload,
                timeout=self.timeout_seconds,
            )
        except requests.RequestException as exc:
            # The broker may have received the order before the connection failed.
            self.ledger.set_state(intent, OrderState.UNKNOWN, response={"transport_error": type(exc).__name__})
            raise RuntimeError("주문 응답이 불명확합니다. 재전송하지 말고 계좌·미체결을 먼저 대조하세요.") from exc

        try:
            body = response.json()
        except ValueError:
            self.ledger.set_state(intent, OrderState.UNKNOWN, response={"http_status": response.status_code})
            raise RuntimeError("주문 응답 형식을 확인할 수 없습니다. 상태 대조 전 재전송을 금지합니다.")
        if not response.ok:
            state = OrderState.REJECTED if response.status_code < 500 else OrderState.UNKNOWN
            self.ledger.set_state(intent, state, response={"http_status": response.status_code})
            if state is OrderState.UNKNOWN:
                raise RuntimeError("주문 서버 응답을 확인할 수 없습니다. 상태 대조 전 재전송을 금지합니다.")
            raise RuntimeError(f"키움 모의 주문이 거절되었습니다. HTTP {response.status_code}")
        if not isinstance(body, dict) or "return_code" not in body:
            self.ledger.set_state(intent, OrderState.UNKNOWN, response={"http_status": response.status_code})
            raise RuntimeError("주문 응답 필드가 불완전합니다. 상태 대조 전 재전송을 금지합니다.")
        if str(body.get("return_code")) != "0":
            self.ledger.set_state(intent, OrderState.REJECTED, response=body if isinstance(body, dict) else {})
            raise RuntimeError("키움 모의 주문이 접수되지 않았습니다. 응답을 확인하세요.")
        order_number = str(body.get("ord_no") or "").strip()
        if not order_number:
            self.ledger.set_state(intent, OrderState.UNKNOWN, response={"return_code": body.get("return_code")})
            raise RuntimeError("주문번호가 응답에 없습니다. 상태 대조 전 재전송을 금지합니다.")
        safe_response = {"return_code": body.get("return_code"), "ord_no": order_number}
        self.ledger.set_state(intent, OrderState.ACCEPTED, order_number=order_number, response=safe_response)
        return safe_response


def _normalize_symbol(value) -> str:
    symbol = str(value or "").strip().upper()
    if symbol.startswith("A") and len(symbol) == 7:
        symbol = symbol[1:]
    if len(symbol) != 6 or not symbol.isdigit():
        raise OrderRejected("종목코드는 숫자 6자리여야 합니다.")
    return symbol


def _positive_int(value, label: str) -> int:
    if type(value) is not int or value <= 0:
        raise OrderRejected(f"{label}는 양의 정수여야 합니다.")
    return value
