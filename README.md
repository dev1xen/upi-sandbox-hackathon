<div align="center">

# 🛡️ UPI Guard Sandbox

**Test fraud policies on simulated UPI traffic before they touch a real customer.**

A safe, isolated environment where banks and fintech risk teams can replay realistic fraud attacks, tune rules or ML models, and see the impact on fraud caught, false positives and latency, all in real time.

[![HackIndia Originals](https://img.shields.io/badge/HackIndia%20Originals-FIN%2F%2FNEXT%202027-blueviolet?style=for-the-badge)](https://hackindia.xyz)
[![Track](https://img.shields.io/badge/Theme-Reinventing%20Digital%20Payments-1f6feb?style=for-the-badge)]()
[![Status](https://img.shields.io/badge/Status-Prototype%20%2F%20MVP-orange?style=for-the-badge)]()
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

[🎥 Demo Video](#) · [🌐 Live Demo](#) · [📑 Slides](#) · [🐛 Report a Bug](../../issues)

</div>

---

## 📖 Table of Contents

- [The Problem](#-the-problem)
- [Our Solution](#-our-solution)
- [Demo](#-demo)
- [Key Features](#-key-features)
- [How It Works](#-how-it-works)
- [Sample Policies](#-sample-policies)
- [Attack Scenarios](#-attack-scenarios)
- [Getting Started](#-getting-started)
- [API Reference](#-api-reference)
- [Tech Stack](#-tech-stack)
- [Responsible Use](#-responsible-use--limitations)
- [Roadmap](#-roadmap)
- [Team](#-team)
- [License](#-license)

---

## 🚨 The Problem

UPI processes billions of transactions every month, and fraud tactics evolve just as fast: **phishing links, QR code scams, SIM-swap fraud, mule accounts and rapid velocity attacks**.

Banks face a dilemma when updating fraud rules:

- **Too loose** → fraud slips through.
- **Too strict** → legitimate customers get blocked (false positives), and trust drops.
- **Testing in production** is risky, and real fraud data is sensitive and hard to share.

There is no easy, safe way to ask: *"If we ship this policy tomorrow, what happens?"*

## 💡 Our Solution

**UPI Guard Sandbox** lets risk teams answer that question *before* deployment. It lets you:

| | Capability |
|---|---|
| 🔄 | **Simulate** realistic UPI P2P/P2M traffic mixed with synthetic fraud patterns |
| ⚙️ | **Test and tune** rule-based policies or plug in your own ML risk model |
| 📊 | **Measure** Fraud Caught Rate, False Positive Rate and Decision Latency instantly |

> No real customer data. No production risk. Just fast feedback.

---

## 🎬 Demo

<!-- TODO: replace with a real GIF/screenshot. A 15-30s GIF of the dashboard works best. -->
<div align="center">

![Dashboard Preview](docs/assets/dashboard.gif)

</div>

| Dashboard | Policy Editor | Scenario Replay |
|:---:|:---:|:---:|
| ![](docs/assets/dashboard.png) | ![](docs/assets/policies.png) | ![](docs/assets/replay.png) |

---

## ✨ Key Features

- 🔄 **Synthetic Transaction Generator**: mimics real UPI payloads (VPA, device ID, geo-location, amount, merchant category code, timestamp).
- ⚙️ **Configurable Policy Engine**: toggle, create or edit rules such as velocity checks, new-payee cooling-off periods and high-risk MCC blocking.
- 🧪 **Scenario Replay and Stress Testing**: run pre-built attacks (Account Takeover, Mule Network Burst, Social Engineering) against your ruleset.
- 📊 **Real-Time Risk Dashboard**: live `ALLOW`, `CHALLENGE (OTP)` and `BLOCK` decisions, with the exact policy that triggered each one.
- 🔍 **Explainable Decisions**: every decision ships with a reason code and the rules that fired.
- 🔌 **API-First Design**: integrates with external ML models or an existing fraud management system.

---

## 🏗️ How It Works

```mermaid
flowchart LR
    A[Transaction Simulator<br/>normal + fraud patterns] --> B[Policy & Risk Engine<br/>rules / ML model]
    B --> C{Decision}
    C -->|low risk| D[ALLOW]
    C -->|medium risk| E[CHALLENGE · OTP]
    C -->|high risk| F[BLOCK + Alert]
    D & E & F --> G[Analytics & Audit Log<br/>Fraud Caught · FPR · Latency]
    G --> H[Dashboard]
```

Each simulated transaction carries a ground-truth label (`legit` or `fraud`). Comparing it with the engine's decision gives true detection and false-positive metrics.

### Metrics we track

| Metric | Meaning |
|---|---|
| **Fraud Caught Rate** | % of fraudulent transactions that were challenged or blocked |
| **False Positive Rate** | % of legitimate transactions wrongly challenged or blocked |
| **Decision Latency** | Time taken by the engine to return a decision (p50 / p95) |

<!-- TODO: add your real benchmark numbers once you have them -->
> 📈 **Baseline results (default policy set, 10,000 txns, 3% fraud):** Fraud Caught `__%` · FPR `__%` · p95 latency `__ ms`

---

## 📜 Sample Policies

| Policy ID | Rule | Action |
| :--- | :--- | :--- |
| `POL-001` | More than 3 transactions to a new VPA within 5 minutes | `CHALLENGE` (step-up auth) |
| `POL-002` | Amount > ₹50,000 from a newly registered device | `BLOCK` |
| `POL-003` | Impossible travel (location jump > 500 km in < 30 min) | `BLOCK` |
| `POL-004` | High-frequency transfers matching a flagged mule-VPA pattern | `BLOCK` + alert |

Policies are defined in JSON so they can be versioned and shared:

```json
{
  "id": "POL-002",
  "when": { "amount_gt": 50000, "device_age_hours_lt": 24 },
  "action": "BLOCK",
  "reason": "High-value transfer from a new device"
}
```

## 🎯 Attack Scenarios

| Scenario | What it simulates |
|---|---|
| **Account Takeover** | New device + SIM-swap followed by rapid high-value transfers |
| **Mule Network Burst** | Many accounts funnelling funds to a small set of VPAs |
| **Social Engineering** | Victim-initiated payments to new payees after a phishing prompt |
| **Velocity Attack** | Burst of small transactions to dodge amount-based limits |

---

## 🚀 Getting Started

### Prerequisites

<!-- TODO: update to match your stack -->
- Python 3.10+ (or Node.js 18+)
- Git
- Docker *(optional, for one-command setup)*

### Installation

```bash
# 1. Clone the repo
git clone https://github.com/<your-username>/<your-repo>.git
cd <your-repo>

# 2. Install dependencies
pip install -r requirements.txt        # or: npm install

# 3. Start the sandbox
python app.py                          # or: npm run dev
```

Then open **http://localhost:8000** to start simulating.

### Run with Docker

```bash
docker compose up --build
```

### Quick start (60 seconds)

1. Open the dashboard and click **Start Simulation**.
2. Pick a scenario, such as *Mule Network Burst*.
3. Toggle policies on or off in the **Policy Editor** and watch the metrics change live.

---

## 🔌 API Reference

<!-- TODO: adjust endpoints to match your implementation -->

**Score a transaction**

```http
POST /api/v1/evaluate
```

```json
{
  "txn_id": "TXN123456",
  "payer_vpa": "rahul@upi",
  "payee_vpa": "newpayee@upi",
  "amount": 75000,
  "device_id": "dev-9f2a",
  "geo": { "lat": 19.07, "lon": 72.87 },
  "mcc": "6012",
  "timestamp": "2027-01-20T10:15:00Z"
}
```

**Response**

```json
{
  "decision": "BLOCK",
  "risk_score": 0.92,
  "triggered_policies": ["POL-002"],
  "reason": "High-value transfer from a new device",
  "latency_ms": 8
}
```

| Endpoint | Description |
|---|---|
| `POST /api/v1/evaluate` | Evaluate a single transaction |
| `POST /api/v1/simulate` | Run a scenario and return metrics |
| `GET /api/v1/policies` | List active policies |
| `PUT /api/v1/policies/{id}` | Create or update a policy |

---

## 🛠️ Tech Stack

<!-- TODO: fill in your actual stack -->

| Layer | Technology |
|---|---|
| Backend | `[e.g., FastAPI / Node.js]` |
| Frontend | `[e.g., React + Tailwind CSS]` |
| Database | `[e.g., SQLite / PostgreSQL / Redis]` |
| Fraud Engine | `[e.g., custom rule engine + scikit-learn]` |
| Deployment | `[e.g., Docker / Vercel / Render]` |

---

## 🔒 Responsible Use & Limitations

- **All data is synthetic.** The sandbox never handles real customer or payment information.
- This is a **simulation tool**. It does not connect to NPCI or any live UPI rails and is not affiliated with NPCI.
- Metrics depend on how realistic the generated traffic is. Treat results as a strong signal, not a guarantee, and validate on production-shadow data before release.

---

## 🗺️ Roadmap

- [ ] LLM-powered explainability for flagged transactions ("Why was this blocked?")
- [ ] Policy version control and A/B testing (two policies side by side)
- [ ] Simulated NPCI response codes and webhook notifications
- [ ] Graph visualization for mule-account network detection
- [ ] Import anonymized transaction logs for replay

---

## 👥 Team

**Team DuoDomain**, built for **HackIndia Originals: FIN//NEXT 2027**

| Name | Role | GitHub |
|---|---|---|
| **Your Name** | `[e.g., Backend & Risk Engine]` | [@your-github](https://github.com/your-github) |
| **Teammate's Name** | `[e.g., Frontend & Dashboard]` | [@friend-github](https://github.com/friend-github) |

---

## 📄 License

Released under the [MIT License](LICENSE).

<div align="center">

Built with ☕ and code for **HackIndia Originals · FIN//NEXT 2027**

</div>
