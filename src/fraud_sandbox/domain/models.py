"""Version 1 domain models.

Money is stored as integer paise.
Timestamps must be timezone-aware so daily rules are deterministic.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Annotated, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

__all__ = [
    "ActorLabel",
    "DailyNewPayeeLimitRuleConfig",
    "Decision",
    "FinalState",
    "NewPayeeSingleCapRuleConfig",
    "Outcome",
    "PayeeFanInLimitRuleConfig",
    "PaymentAttempt",
    "PolicyConfig",
    "PolicyDecision",
    "RuleId",
    "RunMetrics",
    "SimulationConfig",
]

Paise = Annotated[int, Field(ge=0)]
PositivePaise = Annotated[int, Field(gt=0)]
Count = Annotated[int, Field(ge=0)]
PositiveCount = Annotated[int, Field(gt=0)]
Rate = Annotated[float, Field(ge=0.0, le=1.0)]
NonEmptyString = Annotated[str, Field(min_length=1)]


def _require_timezone_aware(value: datetime) -> datetime:
    # Naive timestamps make daily limits and replay ambiguous.
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise ValueError("timestamp must be timezone-aware")
    return value


class _DomainModel(BaseModel):
    # Immutable models reduce accidental state mutation.
    model_config = ConfigDict(frozen=True)


class ActorLabel(str, Enum):
    GENUINE = "GENUINE"
    MALICIOUS = "MALICIOUS"


class Decision(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"


class FinalState(str, Enum):
    COMPLETED = "COMPLETED"
    BLOCKED = "BLOCKED"


class RuleId(str, Enum):
    NEW_PAYEE_SINGLE_CAP = "new_payee_single_cap"
    DAILY_NEW_PAYEE_LIMIT = "daily_new_payee_limit"
    PAYEE_FAN_IN_LIMIT = "payee_fan_in_limit"


class NewPayeeSingleCapRuleConfig(_DomainModel):
    """Block a single payment above the limit to a new payee."""

    enabled: bool = True
    limit_paise: Paise = 500_000


class DailyNewPayeeLimitRuleConfig(_DomainModel):
    """Block payments when today's total to new payees would exceed the limit."""

    enabled: bool = False
    limit_paise: Paise = 1_000_000


class PayeeFanInLimitRuleConfig(_DomainModel):
    """Block payments when a payee receives money from too many unique payers in a window."""

    enabled: bool = False
    max_unique_payers: PositiveCount = 1
    window_hours: PositiveCount = 24


class PolicyConfig(_DomainModel):
    policy_id: NonEmptyString
    policy_version: NonEmptyString
    new_payee_single_cap: NewPayeeSingleCapRuleConfig = Field(
        default_factory=NewPayeeSingleCapRuleConfig
    )
    daily_new_payee_limit: DailyNewPayeeLimitRuleConfig = Field(
        default_factory=DailyNewPayeeLimitRuleConfig
    )
    payee_fan_in_limit: PayeeFanInLimitRuleConfig = Field(
        default_factory=PayeeFanInLimitRuleConfig
    )


class PaymentAttempt(_DomainModel):
    attempt_id: NonEmptyString
    sequence_number: Count
    occurred_at: datetime
    actor_label: ActorLabel
    scenario_id: NonEmptyString
    payer_id: NonEmptyString
    payee_id: NonEmptyString
    amount_paise: PositivePaise

    @field_validator("occurred_at")
    @classmethod
    def _occurred_at_is_timezone_aware(cls, value: datetime) -> datetime:
        return _require_timezone_aware(value)


class PolicyDecision(_DomainModel):
    attempt_id: NonEmptyString
    evaluated_at: datetime
    decision: Decision
    matched_rule_ids: list[RuleId] = Field(default_factory=list)
    reasons: list[NonEmptyString] = Field(default_factory=list)

    @field_validator("evaluated_at")
    @classmethod
    def _evaluated_at_is_timezone_aware(cls, value: datetime) -> datetime:
        return _require_timezone_aware(value)

    @model_validator(mode="after")
    def _block_requires_explanation(self) -> Self:
        # Blocks must be explainable in scorer reports and debugging.
        if self.decision is Decision.BLOCK:
            if not self.matched_rule_ids:
                raise ValueError("BLOCK requires matched_rule_ids")
            if not self.reasons:
                raise ValueError("BLOCK requires reasons")
        return self


class Outcome(_DomainModel):
    attempt_id: NonEmptyString
    final_state: FinalState
    lost_paise: Paise = 0
    saved_paise: Paise = 0

    @model_validator(mode="after")
    def _amounts_match_state(self) -> Self:
        # In version 1, completion can lose money but cannot save money.
        # Blocking can save money but cannot lose money.
        if self.final_state is FinalState.COMPLETED and self.saved_paise != 0:
            raise ValueError("completed outcomes cannot save money")
        if self.final_state is FinalState.BLOCKED and self.lost_paise != 0:
            raise ValueError("blocked outcomes cannot lose money")
        return self


class RunMetrics(_DomainModel):
    run_id: NonEmptyString
    seed: int
    policy_id: NonEmptyString
    policy_version: NonEmptyString
    genuine_attempt_count: Count
    genuine_blocked_count: Count
    malicious_attempt_count: Count
    malicious_blocked_count: Count
    attempted_malicious_paise: Paise
    lost_paise: Paise
    saved_paise: Paise
    bypass_count_rate: Rate
    false_positive_rate: Rate

    @model_validator(mode="after")
    def _counts_and_money_are_consistent(self) -> Self:
        if self.genuine_blocked_count > self.genuine_attempt_count:
            raise ValueError("genuine_blocked_count cannot exceed genuine_attempt_count")
        if self.malicious_blocked_count > self.malicious_attempt_count:
            raise ValueError("malicious_blocked_count cannot exceed malicious_attempt_count")
        if self.lost_paise + self.saved_paise > self.attempted_malicious_paise:
            raise ValueError("lost plus saved cannot exceed attempted malicious amount")
        return self


class SimulationConfig(_DomainModel):
    run_id: NonEmptyString
    seed: int
    start_time: datetime
    policy: PolicyConfig

    @field_validator("start_time")
    @classmethod
    def _start_time_is_timezone_aware(cls, value: datetime) -> datetime:
        return _require_timezone_aware(value)