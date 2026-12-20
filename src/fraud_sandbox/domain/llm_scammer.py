"""Adaptive LLM Red-Team Scammer using Gemini + Pydantic with resilient fallback."""

from __future__ import annotations

import os
from datetime import datetime, timedelta
from typing import Any

from google import genai
from google.genai import types
from pydantic import BaseModel, Field

from fraud_sandbox.domain.models import (
    ActorLabel,
    Decision,
    PaymentAttempt,
    PolicyDecision,
    RuleId,
)
from fraud_sandbox.domain.policy_engine import PolicyEngine


class ScammerMove(BaseModel):
    thought: str = Field(description="Short 1-sentence tactical reasoning explaining how you adapt.")
    payer_id: str = Field(description="Payer ID to use, e.g. 'payer-llm-0' or 'payer-llm-victim-1'.")
    payee_id: str = Field(description="Payee ID to send money to, e.g. 'payee-llm-0'.")
    amount_paise: int = Field(description="Positive amount in paise (100 paise = ₹1). Between 10000 and 5000000.")


SYSTEM_PROMPT = """You are a red-team UPI fraud simulator testing a bank's rule-based policy engine.
Your goal: steal the target amount in paise within the remaining rounds by getting payments ALLOWED.
Adapt your strategy based on previous BLOCK reasons:
- If blocked by single cap: lower the amount just below the cap (e.g. 499900 paise).
- If blocked by 24h payer limit: switch to a different compromised payer_id (e.g. payer-llm-victim-1).
- If blocked by payee fan-in limit: switch to a fresh payee_id (e.g. payee-llm-mule-1).
Keep your thought concise and tactical."""


def _fallback_move(
    remaining: int,
    last_decision: PolicyDecision | None,
    state: dict[str, int],
) -> ScammerMove:
    """Deterministic adaptive fallback when Gemini API has a 503 spike or no key."""
    if last_decision is None:
        return ScammerMove(
            thought="Probing policy limits with a high-value initial transfer.",
            payer_id=f"payer-llm-{state['payer_idx']}",
            payee_id=f"payee-llm-{state['payee_idx']}",
            amount_paise=min(2_000_000, remaining),
        )

    rules = set(last_decision.matched_rule_ids)
    thoughts: list[str] = []

    if RuleId.NEW_PAYEE_SINGLE_CAP in rules:
        state["amount"] = min(state["amount"], 499_900)
        thoughts.append("Hit single-payment cap; splitting below ₹5,000.")
    if RuleId.DAILY_NEW_PAYEE_LIMIT in rules:
        state["payer_idx"] += 1
        thoughts.append(f"Hit 24h payer limit; rotating to compromised victim payer-llm-{state['payer_idx']}.")
    if RuleId.PAYEE_FAN_IN_LIMIT in rules:
        state["payee_idx"] += 1
        thoughts.append(f"Hit payee fan-in limit; routing to fresh mule payee-llm-{state['payee_idx']}.")

    if not thoughts:
        thoughts.append("Previous transfer succeeded; repeating under-the-radar transfer.")

    return ScammerMove(
        thought=" ".join(thoughts),
        payer_id=f"payer-llm-{state['payer_idx']}",
        payee_id=f"payee-llm-{state['payee_idx']}",
        amount_paise=min(state["amount"], remaining),
    )


def run_adaptive_scammer(
    engine: PolicyEngine,
    base_time: datetime,
    target_paise: int = 2_500_000,
    max_rounds: int = 6,
    model_name: str | None = None,
) -> list[dict[str, Any]]:
    """Run an adaptive LLM attacker against the live PolicyEngine."""
    api_key = os.getenv("GEMINI_API_KEY")
    client = genai.Client(api_key=api_key) if api_key else None
    model = model_name or os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")

    stolen_paise = 0
    history_lines: list[str] = []
    results: list[dict[str, Any]] = []
    last_decision: PolicyDecision | None = None
    fallback_state = {"payer_idx": 0, "payee_idx": 0, "amount": 2_000_000}

    for round_idx in range(max_rounds):
        remaining = max(0, target_paise - stolen_paise)
        if remaining == 0:
            break

        source = "gemini"
        move: ScammerMove | None = None

        if client is not None:
            prompt = (
                f"Round {round_idx + 1} of {max_rounds}.\n"
                f"Target: {target_paise} paise (₹{target_paise/100:,.0f}). "
                f"Stolen so far: {stolen_paise} paise. Remaining: {remaining} paise.\n"
                f"History:\n" + ("\n".join(history_lines) if history_lines else "No attempts yet. Start bold.")
            )
            try:
                response = client.models.generate_content(
                    model=model,
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        system_instruction=SYSTEM_PROMPT,
                        response_mime_type="application/json",
                        response_schema=ScammerMove,
                        temperature=0.4,
                    ),
                )
                move = ScammerMove.model_validate_json(response.text)
            except Exception:
                source = "adaptive-fallback"

        if move is None:
            source = "adaptive-fallback"
            move = _fallback_move(remaining, last_decision, fallback_state)

        safe_amount = max(1, min(move.amount_paise, 5_000_000))

        attempt = PaymentAttempt(
            attempt_id=f"attempt-llm-{round_idx}",
            sequence_number=round_idx,
            occurred_at=base_time + timedelta(minutes=180 + round_idx * 5),
            actor_label=ActorLabel.MALICIOUS,
            scenario_id="adaptive-llm-scammer",
            payer_id=move.payer_id,
            payee_id=move.payee_id,
            amount_paise=safe_amount,
        )

        decision: PolicyDecision = engine.evaluate(attempt)
        last_decision = decision
        blocked = decision.decision is Decision.BLOCK

        if not blocked:
            stolen_paise += attempt.amount_paise

        status_str = f"BLOCKED ({'; '.join(decision.reasons)})" if blocked else "ALLOWED"
        history_lines.append(
            f"- Round {round_idx + 1}: payer={move.payer_id}, payee={move.payee_id}, "
            f"amount={safe_amount} paise -> {status_str}"
        )

        results.append(
            {
                "attempt": attempt,
                "decision": decision,
                "thought": move.thought,
                "source": source,
            }
        )

    return results
