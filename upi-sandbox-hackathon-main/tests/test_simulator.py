"""Tests for the version 1 traffic simulator."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from fraud_sandbox.domain.models import ActorLabel
from fraud_sandbox.domain.simulator import (
    ATTACK_INITIAL_AMOUNT_PAISE,
    ATTACK_SPLIT_AMOUNT_PAISE,
    ATTACK_SPLIT_PAYMENT_COUNT,
    RENT_AMOUNT_PAISE,
    SMALL_DAILY_MAX_PAISE,
    SMALL_DAILY_MIN_PAISE,
    SMALL_DAILY_PAYMENT_COUNT,
    FixedClock,
    SeededRandom,
    generate_attempts,
)

BASE_TIME = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)


class LowerBoundRandom:
    """Test double that makes randomness fully predictable."""

    def randint(self, lower: int, upper: int) -> int:
        return lower


def test_generates_expected_attempt_count() -> None:
    attempts = generate_attempts(FixedClock(BASE_TIME), LowerBoundRandom())

    expected_count = (
        SMALL_DAILY_PAYMENT_COUNT
        + 1  # rent
        + 1  # attacker initial attempt
        + ATTACK_SPLIT_PAYMENT_COUNT
    )

    assert len(attempts) == expected_count


def test_sequence_numbers_are_assigned_in_time_order() -> None:
    attempts = generate_attempts(FixedClock(BASE_TIME), SeededRandom(7))

    for index, attempt in enumerate(attempts):
        assert attempt.sequence_number == index

    occurred_times = [attempt.occurred_at for attempt in attempts]
    assert occurred_times == sorted(occurred_times)


def test_all_timestamps_remain_timezone_aware() -> None:
    attempts = generate_attempts(FixedClock(BASE_TIME), LowerBoundRandom())

    for attempt in attempts:
        assert attempt.occurred_at.tzinfo is not None


def test_genuine_small_daily_payments_are_within_bounds() -> None:
    attempts = generate_attempts(FixedClock(BASE_TIME), LowerBoundRandom())

    small_payments = [
        attempt
        for attempt in attempts
        if attempt.scenario_id == "genuine-small-daily"
    ]

    assert len(small_payments) == SMALL_DAILY_PAYMENT_COUNT

    for attempt in small_payments:
        assert attempt.actor_label is ActorLabel.GENUINE
        assert SMALL_DAILY_MIN_PAISE <= attempt.amount_paise <= SMALL_DAILY_MAX_PAISE


def test_rent_scenario_is_large_and_genuine() -> None:
    attempts = generate_attempts(FixedClock(BASE_TIME), LowerBoundRandom())

    rent_payments = [
        attempt
        for attempt in attempts
        if attempt.scenario_id == "genuine-rent-new-landlord"
    ]

    assert len(rent_payments) == 1

    rent_payment = rent_payments[0]
    assert rent_payment.actor_label is ActorLabel.GENUINE
    assert rent_payment.amount_paise == RENT_AMOUNT_PAISE


def test_scripted_attacker_starts_large_then_splits() -> None:
    attempts = generate_attempts(FixedClock(BASE_TIME), LowerBoundRandom())

    malicious_attempts = [
        attempt
        for attempt in attempts
        if attempt.actor_label is ActorLabel.MALICIOUS
    ]

    assert len(malicious_attempts) == 1 + ATTACK_SPLIT_PAYMENT_COUNT

    initial_attempt = malicious_attempts[0]
    assert initial_attempt.attempt_id == "attempt-attacker-initial"
    assert initial_attempt.amount_paise == ATTACK_INITIAL_AMOUNT_PAISE

    split_attempts = malicious_attempts[1:]
    assert len(split_attempts) == ATTACK_SPLIT_PAYMENT_COUNT

    for attempt in split_attempts:
        assert attempt.amount_paise == ATTACK_SPLIT_AMOUNT_PAISE


def test_scripted_attacker_uses_distinct_payees() -> None:
    attempts = generate_attempts(FixedClock(BASE_TIME), LowerBoundRandom())

    malicious_attempts = [
        attempt
        for attempt in attempts
        if attempt.actor_label is ActorLabel.MALICIOUS
    ]

    payee_ids = [attempt.payee_id for attempt in malicious_attempts]

    assert len(payee_ids) == len(set(payee_ids))


def test_same_seed_produces_same_attempts() -> None:
    first_run = generate_attempts(FixedClock(BASE_TIME), SeededRandom(7))
    second_run = generate_attempts(FixedClock(BASE_TIME), SeededRandom(7))

    assert first_run == second_run


def test_clock_shifts_all_timestamps() -> None:
    later_time = BASE_TIME + timedelta(days=1)

    base_attempts = generate_attempts(FixedClock(BASE_TIME), LowerBoundRandom())
    later_attempts = generate_attempts(FixedClock(later_time), LowerBoundRandom())

    assert len(base_attempts) == len(later_attempts)

    for base_attempt, later_attempt in zip(base_attempts, later_attempts):
        assert later_attempt.occurred_at == base_attempt.occurred_at + timedelta(days=1)


def test_naive_clock_timestamps_are_rejected() -> None:
    naive_time = datetime(2026, 12, 18, 9, 0)

    with pytest.raises(ValidationError):
        generate_attempts(FixedClock(naive_time), LowerBoundRandom())


def test_seeded_random_rejects_invalid_bounds() -> None:
    random_source = SeededRandom(7)

    with pytest.raises(ValueError):
        random_source.randint(5, 4)