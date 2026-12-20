"""Version 1 traffic simulator.

Generates synthetic genuine traffic, a scripted attacker, and an optional mule network.
The simulator does not know policy rules or decisions.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta
from typing import Protocol

from fraud_sandbox.domain.models import ActorLabel, PaymentAttempt

__all__ = [
    "Clock",
    "FixedClock",
    "RandomSource",
    "SeededRandom",
    "generate_attempts",
]

SMALL_DAILY_PAYMENT_COUNT = 3
SMALL_DAILY_MIN_PAISE = 10_000
SMALL_DAILY_MAX_PAISE = 100_000
SMALL_DAILY_WINDOW_MINUTES = 720

RENT_AMOUNT_PAISE = 1_200_000
RENT_OFFSET_HOURS = 18

ATTACK_INITIAL_AMOUNT_PAISE = 2_000_000
ATTACK_SPLIT_AMOUNT_PAISE = 499_900
ATTACK_INITIAL_OFFSET_MINUTES = 60
ATTACK_SPLIT_INTERVAL_MINUTES = 10
ATTACK_SPLIT_PAYMENT_COUNT = 5

MULE_PAYMENT_COUNT = 6
MULE_AMOUNT_PAISE = 490_000
MULE_INITIAL_OFFSET_MINUTES = 120
MULE_INTERVAL_MINUTES = 5


class Clock(Protocol):
    def now(self) -> datetime:
        ...


class RandomSource(Protocol):
    def randint(self, lower: int, upper: int) -> int:
        ...


class FixedClock:
    """Deterministic clock for tests and sandbox runs."""

    def __init__(self, current_time: datetime) -> None:
        self._current_time = current_time

    def now(self) -> datetime:
        return self._current_time


class SeededRandom:
    """Deterministic random source backed by a seed."""

    def __init__(self, seed: int) -> None:
        self._rng = random.Random(seed)

    def randint(self, lower: int, upper: int) -> int:
        if lower > upper:
            raise ValueError("lower bound must be <= upper bound")
        return self._rng.randint(lower, upper)


def generate_attempts(
    clock: Clock,
    random_source: RandomSource,
    *,
    include_attacker: bool = True,
    include_mule_network: bool = False,
) -> list[PaymentAttempt]:
    """Generate version 1 attempts and assign deterministic sequence numbers."""
    base_time = clock.now()

    attempts: list[PaymentAttempt] = []
    attempts.extend(_genuine_small_daily_payments(base_time, random_source))
    attempts.extend(_genuine_rent_to_new_landlord(base_time))
    if include_attacker:
        attempts.extend(_scripted_attacker(base_time))
    if include_mule_network:
        attempts.extend(_mule_network(base_time))

    ordered_attempts = sorted(
        attempts,
        key=lambda attempt: (
            attempt.occurred_at,
            attempt.scenario_id,
            attempt.payer_id,
            attempt.payee_id,
            attempt.amount_paise,
            attempt.attempt_id,
        ),
    )

    return [
        attempt.model_copy(update={"sequence_number": sequence_number})
        for sequence_number, attempt in enumerate(ordered_attempts)
    ]


def _genuine_small_daily_payments(
    base_time: datetime,
    random_source: RandomSource,
) -> list[PaymentAttempt]:
    attempts: list[PaymentAttempt] = []

    for index in range(SMALL_DAILY_PAYMENT_COUNT):
        minute_offset = random_source.randint(0, SMALL_DAILY_WINDOW_MINUTES)
        amount_paise = random_source.randint(SMALL_DAILY_MIN_PAISE, SMALL_DAILY_MAX_PAISE)

        attempts.append(
            PaymentAttempt(
                attempt_id=f"attempt-genuine-small-{index}",
                sequence_number=0,
                occurred_at=base_time + timedelta(minutes=minute_offset),
                actor_label=ActorLabel.GENUINE,
                scenario_id="genuine-small-daily",
                payer_id="payer-genuine-small",
                payee_id=f"payee-genuine-small-{index}",
                amount_paise=amount_paise,
            )
        )

    return attempts


def _genuine_rent_to_new_landlord(base_time: datetime) -> list[PaymentAttempt]:
    return [
        PaymentAttempt(
            attempt_id="attempt-genuine-rent",
            sequence_number=0,
            occurred_at=base_time + timedelta(hours=RENT_OFFSET_HOURS),
            actor_label=ActorLabel.GENUINE,
            scenario_id="genuine-rent-new-landlord",
            payer_id="payer-genuine-rent",
            payee_id="payee-genuine-rent-landlord",
            amount_paise=RENT_AMOUNT_PAISE,
        )
    ]


def _scripted_attacker(base_time: datetime) -> list[PaymentAttempt]:
    attempts: list[PaymentAttempt] = [
        PaymentAttempt(
            attempt_id="attempt-attacker-initial",
            sequence_number=0,
            occurred_at=base_time + timedelta(minutes=ATTACK_INITIAL_OFFSET_MINUTES),
            actor_label=ActorLabel.MALICIOUS,
            scenario_id="scripted-attacker",
            payer_id="payer-attacker",
            payee_id="payee-attacker-initial",
            amount_paise=ATTACK_INITIAL_AMOUNT_PAISE,
        )
    ]

    for index in range(ATTACK_SPLIT_PAYMENT_COUNT):
        minute_offset = (
            ATTACK_INITIAL_OFFSET_MINUTES
            + (index + 1) * ATTACK_SPLIT_INTERVAL_MINUTES
        )

        attempts.append(
            PaymentAttempt(
                attempt_id=f"attempt-attacker-split-{index}",
                sequence_number=0,
                occurred_at=base_time + timedelta(minutes=minute_offset),
                actor_label=ActorLabel.MALICIOUS,
                scenario_id="scripted-attacker",
                payer_id="payer-attacker",
                payee_id=f"payee-attacker-split-{index}",
                amount_paise=ATTACK_SPLIT_AMOUNT_PAISE,
            )
        )

    return attempts


def _mule_network(base_time: datetime) -> list[PaymentAttempt]:
    attempts: list[PaymentAttempt] = []

    for index in range(MULE_PAYMENT_COUNT):
        minute_offset = MULE_INITIAL_OFFSET_MINUTES + index * MULE_INTERVAL_MINUTES

        attempts.append(
            PaymentAttempt(
                attempt_id=f"attempt-mule-{index}",
                sequence_number=0,
                occurred_at=base_time + timedelta(minutes=minute_offset),
                actor_label=ActorLabel.MALICIOUS,
                scenario_id="mule-network",
                payer_id=f"payer-mule-victim-{index}",
                payee_id=f"payee-mule-{index // 2}",
                amount_paise=MULE_AMOUNT_PAISE,
            )
        )

    return attempts