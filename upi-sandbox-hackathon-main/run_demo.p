from datetime import datetime, timezone

from fraud_sandbox.domain.models import PolicyConfig
from fraud_sandbox.domain.policy_engine import PolicyEngine
from fraud_sandbox.domain.simulator import FixedClock, SeededRandom, generate_attempts

start = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
attempts = generate_attempts(FixedClock(start), SeededRandom(7))
engine = PolicyEngine(PolicyConfig(policy_id="policy-v1", policy_version="1"))

for attempt in attempts:
    result = engine.evaluate(attempt)
    print(attempt.scenario_id, attempt.amount_paise / 100,
          result.decision, result.reasons)