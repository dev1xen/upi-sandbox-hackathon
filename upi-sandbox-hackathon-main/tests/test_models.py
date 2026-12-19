"""Tests for version 1 models."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from fraud_sandbox.domain.models import (
    ActorLabel,
    DailyNewPayeeLimitRuleConfig,
    Decision,
    FinalState,
    NewPayeeSingleCapRuleConfig,
    Outcome,
    PaymentAttempt,
    PolicyConfig,
    PolicyDecision,
    RuleId,
    RunMetrics,
    SimulationConfig,
)

NOW = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)


def make_attempt(
    attempt_id: str = "attempt-1",
    sequence_number: int = 0,
    occurred_at: datetime = NOW,
    actor_label: ActorLabel = ActorLabel.MALICIOUS,
    scenario_id: str = "scripted-attacker",
    payer_id: str = "payer-attacker-1",
    payee_id: str = "payee-new-1",
    amount_paise: int = 2_000_000,
) -> PaymentAttempt:
    return PaymentAttempt(
        attempt_id=attempt_id,
        sequence_number=sequence_number,
        occurred_at=occurred_at,
        actor_label=actor_label,
        scenario_id=scenario_id,
        payer_id=payer_id,
        payee_id=payee_id,
        amount_paise=amount_paise,
    )


def make_policy() -> PolicyConfig:
    return PolicyConfig(policy_id="policy-v1", policy_version="1")


def make_metrics(
    genuine_attempt_count: int = 2,
    genuine_blocked_count: int = 1,
    malicious_attempt_count: int = 3,
    malicious_blocked_count: int = 1,
    attempted_malicious_paise: int = 3_000_000,
    lost_paise: int = 2_000_000,
    saved_paise: int = 1_000_000,
    bypass_count_rate: float = 2 / 3,
    false_positive_rate: float = 1 / 2,
) -> RunMetrics:
    return RunMetrics(
        run_id="run-1",
        seed=7,
        policy_id="policy-v1",
        policy_version="1",
        genuine_attempt_count=genuine_attempt_count,
        genuine_blocked_count=genuine_blocked_count,
        malicious_attempt_count=malicious_attempt_count,
        malicious_blocked_count=malicious_blocked_count,
        attempted_malicious_paise=attempted_malicious_paise,
        lost_paise=lost_paise,
        saved_paise=saved_paise,
        bypass_count_rate=bypass_count_rate,
        false_positive_rate=false_positive_rate,
    )


def test_payment_attempt_accepts_valid_data() -> None:
    attempt = make_attempt()

    assert attempt.amount_paise == 2_000_000
    assert attempt.actor_label is ActorLabel.MALICIOUS


def test_payment_attempt_rejects_negative_amount() -> None:
    with pytest.raises(ValidationError):
        make_attempt(amount_paise=-1)


def test_payment_attempt_rejects_zero_amount() -> None:
    with pytest.raises(ValidationError):
        make_attempt(amount_paise=0)


def test_payment_attempt_rejects_naive_datetime() -> None:
    naive_time = datetime(2026, 12, 18, 9, 0)

    with pytest.raises(ValidationError):
        make_attempt(occurred_at=naive_time)


def test_new_payee_single_cap_defaults_on() -> None:
    rule = NewPayeeSingleCapRuleConfig()

    assert rule.enabled is True
    assert rule.limit_paise == 500_000


def test_daily_new_payee_limit_defaults_off() -> None:
    rule = DailyNewPayeeLimitRuleConfig()

    assert rule.enabled is False
    assert rule.limit_paise == 1_000_000


def test_policy_defaults_match_version_one_design() -> None:
    policy = make_policy()

    assert policy.new_payee_single_cap.enabled is True
    assert policy.daily_new_payee_limit.enabled is False


def test_allow_decision_needs_no_rule_or_reason() -> None:
    decision = PolicyDecision(
        attempt_id="attempt-1",
        evaluated_at=NOW,
        decision=Decision.ALLOW,
    )

    assert decision.decision is Decision.ALLOW


def test_block_decision_requires_rule_and_reason() -> None:
    with pytest.raises(ValidationError):
        PolicyDecision(
            attempt_id="attempt-1",
            evaluated_at=NOW,
            decision=Decision.BLOCK,
        )


def test_block_decision_accepts_rule_and_reason() -> None:
    decision = PolicyDecision(
        attempt_id="attempt-1",
        evaluated_at=NOW,
        decision=Decision.BLOCK,
        matched_rule_ids=[RuleId.NEW_PAYEE_SINGLE_CAP],
        reasons=["Payment is above the new-payee single-payment cap."],
    )

    assert decision.decision is Decision.BLOCK
    assert decision.matched_rule_ids == [RuleId.NEW_PAYEE_SINGLE_CAP]


def test_completed_outcome_cannot_save_money() -> None:
    with pytest.raises(ValidationError):
        Outcome(
            attempt_id="attempt-1",
            final_state=FinalState.COMPLETED,
            lost_paise=100_000,
            saved_paise=100_000,
        )


def test_blocked_outcome_cannot_lose_money() -> None:
    with pytest.raises(ValidationError):
        Outcome(
            attempt_id="attempt-1",
            final_state=FinalState.BLOCKED,
            lost_paise=100_000,
            saved_paise=100_000,
        )


def test_valid_outcomes_are_accepted() -> None:
    completed = Outcome(
        attempt_id="attempt-1",
        final_state=FinalState.COMPLETED,
        lost_paise=499_900,
    )
    blocked = Outcome(
        attempt_id="attempt-2",
        final_state=FinalState.BLOCKED,
        saved_paise=2_000_000,
    )

    assert completed.lost_paise == 499_900
    assert blocked.saved_paise == 2_000_000


def test_metrics_reject_blocked_count_greater_than_attempt_count() -> None:
    with pytest.raises(ValidationError):
        make_metrics(
            malicious_attempt_count=1,
            malicious_blocked_count=2,
        )


def test_metrics_reject_money_greater_than_attempted_malicious_amount() -> None:
    with pytest.raises(ValidationError):
        make_metrics(
            attempted_malicious_paise=100,
            lost_paise=80,
            saved_paise=30,
        )


def test_metrics_accept_consistent_values() -> None:
    metrics = make_metrics()

    assert metrics.genuine_blocked_count <= metrics.genuine_attempt_count
    assert metrics.malicious_blocked_count <= metrics.malicious_attempt_count
    assert metrics.lost_paise + metrics.saved_paise <= metrics.attempted_malicious_paise


def test_simulation_config_requires_timezone_aware_start_time() -> None:
    with pytest.raises(ValidationError):
        SimulationConfig(
            run_id="run-1",
            seed=7,
            start_time=datetime(2026, 12, 18, 9, 0),
            policy=make_policy(),
        )


def test_simulation_config_accepts_valid_data() -> None:
    config = SimulationConfig(
        run_id="run-1",
        seed=7,
        start_time=NOW,
        policy=make_policy(),
    )

    assert config.policy.policy_id == "policy-v1"