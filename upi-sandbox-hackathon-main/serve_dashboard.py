"""Serve the dashboard and run the real fraud_sandbox code behind it.

Usage (from the project root, next to run_demo.py):

    python serve_dashboard.py          # http://127.0.0.1:8000
    python serve_dashboard.py 9000     # custom port

Uses only the standard library plus your own package. The dashboard asks
/api/dashboard for results; every number it shows comes from generate_attempts,
PolicyEngine, Outcome and RunMetrics.
"""

from __future__ import annotations

import inspect
import json
import sys
from datetime import datetime, timezone
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))  # works even if the package is not pip-installed

from fraud_sandbox.domain.llm_scammer import run_adaptive_scammer  # noqa: E402
from fraud_sandbox.domain.models import (  # noqa: E402
    ActorLabel,
    DailyNewPayeeLimitRuleConfig,
    Decision,
    FinalState,
    NewPayeeSingleCapRuleConfig,
    Outcome,
    PayeeFanInLimitRuleConfig,
    PolicyConfig,
    RunMetrics,
)
from fraud_sandbox.domain.policy_engine import PolicyEngine  # noqa: E402
from fraud_sandbox.domain.simulator import (  # noqa: E402
    FixedClock,
    SeededRandom,
    generate_attempts,
)

DASHBOARD_DIR = ROOT / "dashboard"
START_TIME = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
CAP_GRID = [200_000, 500_000, 1_000_000, 1_500_000]
DAILY_GRID = [0, 500_000, 1_000_000, 1_500_000]  # 0 means the daily rule is off
SUPPORTS_MULE = "include_mule_network" in inspect.signature(generate_attempts).parameters


def build_policy(
    cap_on: bool,
    cap: int,
    daily_on: bool,
    daily: int,
    fan_in_on: bool = False,
    fan_in: int = 1,
) -> PolicyConfig:
    return PolicyConfig(
        policy_id="dashboard-policy",
        policy_version="1",
        new_payee_single_cap=NewPayeeSingleCapRuleConfig(enabled=cap_on, limit_paise=cap),
        daily_new_payee_limit=DailyNewPayeeLimitRuleConfig(enabled=daily_on, limit_paise=daily),
        payee_fan_in_limit=PayeeFanInLimitRuleConfig(
            enabled=fan_in_on,
            max_unique_payers=max(1, fan_in),
        ),
    )


def run_once(seed: int, policy: PolicyConfig, attacker: bool, mule: bool):
    """One full run: generate attempts, evaluate each one, score the result."""
    kwargs = {"include_mule_network": mule} if SUPPORTS_MULE else {}
    attempts = generate_attempts(FixedClock(START_TIME), SeededRandom(seed), **kwargs)

    if not attacker:
        kept = [a for a in attempts if a.scenario_id != "scripted-attacker"]
        attempts = [a.model_copy(update={"sequence_number": i}) for i, a in enumerate(kept)]

    engine = PolicyEngine(policy)  # one engine per run, attempts in time order
    decisions = [engine.evaluate(a) for a in attempts]
    return attempts, decisions, score(seed, policy, attempts, decisions)


def score(seed, policy, attempts, decisions) -> RunMetrics:
    genuine = genuine_blocked = malicious = malicious_blocked = 0
    attempted = lost = saved = 0

    for attempt, decision in zip(attempts, decisions):
        blocked = decision.decision is Decision.BLOCK
        is_malicious = attempt.actor_label is ActorLabel.MALICIOUS
        outcome = Outcome(
            attempt_id=attempt.attempt_id,
            final_state=FinalState.BLOCKED if blocked else FinalState.COMPLETED,
            lost_paise=attempt.amount_paise if is_malicious and not blocked else 0,
            saved_paise=attempt.amount_paise if is_malicious and blocked else 0,
        )
        if is_malicious:
            malicious += 1
            malicious_blocked += blocked
            attempted += attempt.amount_paise
            lost += outcome.lost_paise
            saved += outcome.saved_paise
        else:
            genuine += 1
            genuine_blocked += blocked

    return RunMetrics(
        run_id=f"dashboard-{seed}",
        seed=seed,
        policy_id=policy.policy_id,
        policy_version=policy.policy_version,
        genuine_attempt_count=genuine,
        genuine_blocked_count=genuine_blocked,
        malicious_attempt_count=malicious,
        malicious_blocked_count=malicious_blocked,
        attempted_malicious_paise=attempted,
        lost_paise=lost,
        saved_paise=saved,
        bypass_count_rate=(malicious - malicious_blocked) / malicious if malicious else 0.0,
        false_positive_rate=genuine_blocked / genuine if genuine else 0.0,
    )


def api_dashboard(query: dict[str, list[str]]) -> dict:
    def arg(name: str, default: int) -> int:
        value = int(query.get(name, [str(default)])[0])
        if name not in ("seed",) and value < 0:
            raise ValueError(f"{name} must be >= 0")
        return value

    seed = arg("seed", 7)
    cap_on, daily_on = bool(arg("cap_on", 1)), bool(arg("daily_on", 0))
    cap, daily = arg("cap", 500_000), arg("daily", 1_000_000)
    fan_in_on, fan_in = bool(arg("fan_in_on", 0)), max(1, arg("fan_in", 1))
    attacker, mule = bool(arg("atk", 1)), bool(arg("mule", 0))

    warnings = []
    if mule and not SUPPORTS_MULE:
        warnings.append(
            "Mule network is not in your simulator.py yet (generate_attempts has no "
            "include_mule_network flag), so it is not included in these Python results."
        )

    attempts, decisions, metrics = run_once(
        seed,
        build_policy(cap_on, cap, daily_on, daily, fan_in_on, fan_in),
        attacker,
        mule,
    )

    comparison = [
        run_once(seed, build_policy(c_on, cap, d_on, daily, fan_in_on, fan_in), attacker, mule)[2].model_dump(mode="json")
        for c_on, d_on in [(False, False), (True, False), (True, True)]
    ]
    explorer = [
        {
            "cap": c,
            "daily": d,
            "metrics": run_once(seed, build_policy(True, c, d > 0, d, fan_in_on, fan_in), attacker, mule)[2].model_dump(mode="json"),
        }
        for c in CAP_GRID
        for d in DAILY_GRID
    ]

    return {
        "attempts": [
            {
                **a.model_dump(mode="json"),
                "decision": d.decision.value,
                "matched_rule_ids": [r.value for r in d.matched_rule_ids],
                "reasons": d.reasons,
            }
            for a, d in zip(attempts, decisions)
        ],
        "metrics": metrics.model_dump(mode="json"),
        "comparison": comparison,
        "explorer": explorer,
        "warnings": warnings,
    }


def api_redteam(query: dict[str, list[str]]) -> dict:
    def arg(name: str, default: int) -> int:
        value = int(query.get(name, [str(default)])[0])
        if value < 0:
            raise ValueError(f"{name} must be >= 0")
        return value

    cap_on, daily_on = bool(arg("cap_on", 1)), bool(arg("daily_on", 0))
    cap, daily = arg("cap", 500_000), arg("daily", 1_000_000)
    fan_in_on, fan_in = bool(arg("fan_in_on", 0)), max(1, arg("fan_in", 1))

    policy = build_policy(cap_on, cap, daily_on, daily, fan_in_on, fan_in)
    engine = PolicyEngine(policy)
    results = run_adaptive_scammer(engine, START_TIME)

    rounds = []
    stolen = blocked_paise = allowed_count = blocked_count = 0
    for idx, r in enumerate(results, start=1):
        att, dec = r["attempt"], r["decision"]
        is_blocked = dec.decision is Decision.BLOCK
        if is_blocked:
            blocked_count += 1
            blocked_paise += att.amount_paise
        else:
            allowed_count += 1
            stolen += att.amount_paise
        rounds.append(
            {
                "round": idx,
                "payer_id": att.payer_id,
                "payee_id": att.payee_id,
                "amount_paise": att.amount_paise,
                "decision": dec.decision.value,
                "reasons": dec.reasons,
                "thought": r["thought"],
                "source": r["source"],
            }
        )

    return {
        "rounds": rounds,
        "summary": {
            "stolen_paise": stolen,
            "blocked_paise": blocked_paise,
            "allowed_count": allowed_count,
            "blocked_count": blocked_count,
        },
    }


def default_page() -> str:
    for name in ("index.html", "upi-guard-dashboard.html"):
        if (DASHBOARD_DIR / name).exists():
            return "/" + name
    raise SystemExit(f"No dashboard HTML found in {DASHBOARD_DIR}")


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(DASHBOARD_DIR), **kwargs)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/api/dashboard":
            return self.send_api(api_dashboard, url.query)
        if url.path == "/api/redteam":
            return self.send_api(api_redteam, url.query)
        if url.path == "/":
            self.path = default_page()
        return super().do_GET()

    def send_api(self, fn, query: str):
        try:
            status, payload = 200, fn(parse_qs(query))
        except Exception as error:
            status, payload = 400, {"error": str(error)}
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Dashboard running on the real Python code: http://127.0.0.1:{port}")
    print(f"Mule network supported by simulator.py: {SUPPORTS_MULE}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()