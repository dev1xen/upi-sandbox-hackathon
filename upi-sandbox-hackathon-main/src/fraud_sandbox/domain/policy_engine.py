"""Version 1 policy engine: decides ALLOW or BLOCK for each payment attempt.

Never reads actor_label or scenario_id, which are ground truth for scoring only.
Use one engine per simulation run and evaluate attempts in time order.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from fraud_sandbox.domain.models import (
    Decision,
    PaymentAttempt,
    PolicyConfig,
    PolicyDecision,
    RuleId,
)

DAILY_WINDOW = timedelta(hours=24)


class PolicyEngine:
    def __init__(self, policy: PolicyConfig) -> None:
        self._policy = policy
        self._known_payees: set[tuple[str, str]] = set()
        # payer_id -> (time, amount) of allowed payments to new payees
        self._new_payee_spend: dict[str, list[tuple[datetime, int]]] = {}

    def evaluate(self, attempt: PaymentAttempt) -> PolicyDecision:
        pair = (attempt.payer_id, attempt.payee_id)
        is_new = pair not in self._known_payees
        cutoff = attempt.occurred_at - DAILY_WINDOW
        recent = [
            (time, amount)
            for time, amount in self._new_payee_spend.get(attempt.payer_id, [])
            if time > cutoff
        ]

        rule_ids: list[RuleId] = []
        reasons: list[str] = []

        if is_new:
            cap = self._policy.new_payee_single_cap
            if cap.enabled and attempt.amount_paise > cap.limit_paise:
                rule_ids.append(RuleId.NEW_PAYEE_SINGLE_CAP)
                reasons.append("Payment is above the new-payee single-payment cap.")

            daily = self._policy.daily_new_payee_limit
            total = sum(amount for _, amount in recent) + attempt.amount_paise
            if daily.enabled and total > daily.limit_paise:
                rule_ids.append(RuleId.DAILY_NEW_PAYEE_LIMIT)
                reasons.append("Payment would exceed the 24-hour new-payee limit.")

        # Only allowed payments make a payee known or use up the limit
        if not rule_ids:
            self._known_payees.add(pair)
            if is_new:
                recent.append((attempt.occurred_at, attempt.amount_paise))
        self._new_payee_spend[attempt.payer_id] = recent

        return PolicyDecision(
            attempt_id=attempt.attempt_id,
            evaluated_at=attempt.occurred_at,
            decision=Decision.BLOCK if rule_ids else Decision.ALLOW,
            matched_rule_ids=rule_ids,
            reasons=reasons,
        )
