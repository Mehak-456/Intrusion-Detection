# Real-Time Network Intrusion Detection System (RNIDS)

[![Python 3.11](https://img.shields.io/badge/Python-3.11-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.141-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-18.2-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://reactjs.org)
[![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-1.9-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white)](https://scikit-learn.org)
[![XGBoost](https://img.shields.io/badge/XGBoost-3.2-189AB4?style=for-the-badge)](https://xgboost.ai)
[![TensorFlow](https://img.shields.io/badge/TensorFlow-2.21-FF6F00?style=for-the-badge&logo=tensorflow&logoColor=white)](https://tensorflow.org)
[![Docker](https://img.shields.io/badge/Docker-Compatible-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://docker.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](LICENSE)

**Live Demo:**
- **Frontend Dashboard (Vercel):** https://intrusion-detection-8afm.vercel.app/
- **Backend API & Docs (Render):** https://rnids-backend.onrender.com/docs *(note: Render free tier may take 30–45s to wake from idle; cloud deployment runs in synthetic simulation mode)*

---

## 📌 Project Overview

**Real-Time Network Intrusion Detection System (RNIDS)** is an end-to-end **real-time prototype** combining machine learning and deep learning to monitor network flows, classify signature attacks (DoS, Probe, R2L, U2R), and flag unknown anomalies in real time.

> [!WARNING]
> **Do not claim 99% live accuracy on a resume:** The offline CICIDS2017 CSV holdout scores below reflect clean lab-dataset splits, **not** verified real-world live accuracy. Until `training/compare_pcap_vs_csv.py` confirms live `FlowAggregator` parity against original `CICFlowMeter` PCAPs and false alarms drop on real traffic, Autoencoder-only findings are shown as **`"Unusual Traffic"`** (informational, **no alert raised**). Keep this work on the `cicids2017-experimental` branch; use commit `5355f54` for the current demo.

> [!NOTE]
> **Real CICIDS2017 Live Model (`cicids2017_live_21`):** The supervised classifier (`xgboost_cicids2017`) and Deep Autoencoder on this branch are trained on all **8 official CICIDS2017 ISCX CSV files** (`807,646` sampled/attack flows: `250,000` real `BENIGN` + all `557,646` real attack flows) using the **21 exact flow features** computed by `FlowAggregator`. **Zero synthetic/made-up normal rows** are used for Autoencoder training or calibration.

Built as a final-year **B.Tech (Artificial Intelligence & Machine Learning)** capstone project, RNIDS combines an **XGBoost Classifier (`xgboost_cicids2017`)** for known attack signature matching with a **Deep Autoencoder Neural Network** for zero-day reconstruction error anomaly detection. 

It provides a production-grade FastAPI REST API, a live packet sniffer with automatic simulation fallback, SQLAlchemy database storage, JWT authentication, and a responsive React frontend dashboard featuring real-time telemetry, threat timelines, alert management, and downloadable reports.

---

## 🏗️ System Architecture

```
                                  +------------------------------------+
                                  |       Network Interface /          |
                                  |     Traffic Simulator (Scapy)      |
                                  +------------------------------------+
                                                    |
                                                    v
                                  +------------------------------------+
                                  |     Real-Time Feature Extractor    |
                                  |    (Protocol, Length, Flags, etc.) |
                                  +------------------------------------+
                                                    |
                                                    v
                                  +------------------------------------+
                                  |     Data Preprocessing & Scaler    |
                                  +------------------------------------+
                                                    |
                                                    v
                                  +------------------------------------+
                                  |   HYBRID PREDICTION PIPELINE       |
                                  |                                    |
                                  |  1. Random Forest (Known Attack)   |
                                  |     If Confidence < 65%           |
                                  |  2. Autoencoder (Zero-Day Anomaly) |
                                  +------------------------------------+
                                                    |
                                                    v
                                  +------------------------------------+
                                  |       Risk Assessment Engine       |
                                  |      Score 0-100 (Low/Med/High)    |
                                  +------------------------------------+
                                                    |
                                                    v
                                  +------------------------------------+
                                  |     Alert & DB Persistence         |
                                  |      (SQLAlchemy / SQLite)         |
                                  +------------------------------------+
                                                    |
                                                    v
                                  +------------------------------------+
                                  |       FastAPI Backend REST API     |
                                  +------------------------------------+
                                                    |
                                                    v
                                  +------------------------------------+
                                  |    React + Tailwind CSS Dashboard   |
                                  | (Live Charts, Alerts, Threat Map)  |
                                  +------------------------------------+
```

---

## ✨ Key Features

1. **Hybrid ML Detection Architecture**:
   - **Supervised Classifier (`xgboost_cicids2017`)**: Multi-class classification for known attack categories (`DoS`, `Probe`, `R2L`, `U2R`, `normal`) trained on real CICIDS2017 CSVs with `log1p` scaling on 16 skewed features + `StandardScaler` fit strictly on the 70% training split and sqrt-balanced sample weights.
   - **Deep Autoencoder**: Unsupervised neural network trained strictly on `175,000` real CICIDS2017 `BENIGN` training flows (`21` live-observable features) to detect novel anomalies via reconstruction Mean Squared Error (MSE), with the threshold (`0.059652`) chosen at the **99th percentile of real `BENIGN` validation flows** (never the test set, never synthetic normal rows).
2. **Connection-Level Dual-Mode Capture & Batched Queue**:
   - **Shared `FlowAggregator` (`app/packet_capture/flow_aggregator.py`)**: Judges **completed/expired connections** (closed via `FIN+FIN`, `RST`, idle timeout, or active timeout), NOT individual packets or half-open handshakes. Computes exact **transport-layer payload byte statistics**, packet counts, flow duration, rates, and inter-arrival times (`O(1)` Welford accumulators) matching `CICIDS2017` (`cicids2017_live_21`).
   - **High-Throughput Queue & Batching (`app/packet_capture/sniffer.py`)**: Scapy capture callback ignores loopback API/dashboard traffic (`8000`, `5173` via BPF + Python filter) and pushes headers into a bounded `queue.Queue`. A background worker runs vectorized `pipeline.predict_batch()` + single DB commit per batch — measured on CPU at **`1.62 ms/flow` (`618.9 flows/sec`, `77.1×` faster than `124.54 ms/flow` single-flow inference)** at batch size 96 (`2.79 ms/flow`, `44.6×` faster at batch size 32).
   - **Real-Time Traffic Simulator**: Generates CICIDS2017-compatible synthetic flows for zero-permission demos on Windows/Linux/cloud hosts. Clearly labeled as simulated in the UI and **never** used for training or Autoencoder calibration.
   - **Real PCAP Calibration (`training/calibrate_normal_traffic.py`)**: Strictly requires `--pcap <real_normal.pcap>` (synthetic normal generation removed) to calibrate the Autoencoder on your own recorded normal network traffic.
3. **Dynamic Risk Assessment (0–100 Scale)**:
   - Adds ML confidence weight **only for attack/anomaly classes** so high-confidence normal traffic (even on SSH/DNS/HTTPS ports) stays `Low` and never raises false alerts.
4. **JWT Authentication & Role-Based Access Control (RBAC)**:
   - Protected endpoints require a valid JWT bearer token signed with `SECRET_KEY` (loaded strictly from environment variable; no hardcoded fallback).
   - Self-registration always assigns the least-privilege `analyst` role. Privileged actions (`DELETE /alerts/{id}`, `POST /capture/start`, `POST /capture/stop`, `GET /logs`) require `admin`.
5. **FastAPI Backend & Interactive Swagger Docs**:
   - REST endpoints for `/predict`, `/alerts`, `/capture`, `/packets`, `/statistics`, `/metrics/models`, `/logs`, and `/auth`.
6. **Modern React Dashboard & Data Export**:
   - React, Vite, Tailwind CSS, and Recharts with live risk gauge, traffic delta chart, threat timeline, alert filtering/modals, model evaluation comparison tables, system health console, and CSV/JSON export.
7. **PostgreSQL & Docker Support**:
   - Uses SQLite locally and supports managed PostgreSQL (`DATABASE_URL`) on Render and via Docker Compose (`docker compose up --build`).

---

## 📊 Verified Evaluation Results (Real Official CICIDS2017 ISCX CSVs)

**Dataset:** All 8 official CICIDS2017 ISCX CSV files (`Monday–Friday`, downloaded from ungated Hugging Face mirror `c01dsnap/CIC-IDS2017` — not committed to Git). Stratified **70% / 15% / 15%** split across `807,646` flows (`250,000` real `BENIGN` + all `557,646` real attack flows: `380,699` DoS/DDoS/Heartbleed, `158,930` PortScan, `16,015` Patator/WebAttack, `2,002` Bot/Infiltration):
- **Train:** `565,352` flows | **Validation:** `121,147` flows | **Holdout Test:** `121,147` flows

**Feature Schema (`cicids2017_live_21`):** Uses the **21 exact CICFlowMeter payload/duration/rate/IAT/port features** computed identically by the live `FlowAggregator` (with `O(1)` Welford accumulators and transport-layer `payload_len`). The 6 binary `*_Flag Count` columns (`FIN`, `SYN`, `RST`, `PSH`, `ACK`, `URG`) are **intentionally excluded** because CICFlowMeter's original CICIDS2017 CSV export has a well-known flag-recording quirk (e.g., on `Monday-WorkingHours`: `PSH=1, ACK=0` appears `131,667` times vs `PSH=1, ACK=1` only `13` times, and `FIN=1, SYN=1` appears `0` times), which mismatches standard bidirectional TCP flow tracking. Preprocessing applies `log1p` to skewed byte/duration/rate/IAT columns + `StandardScaler` fit strictly on the training split.

### XGBoost Holdout Test Performance (`121,147` flows)

**Overall:** Accuracy **`99.59%`** | Weighted F1 **`0.9961`** | Macro F1 **`0.9410`**

| Class (CICIDS2017 Mapping) | Precision | Recall | F1-Score | Test Support |
| :--- | :---: | :---: | :---: | :---: |
| **`dos`** (DoS, DDoS, Heartbleed) | 99.79% | 99.87% | **0.9983** | 57,105 |
| **`normal`** (`BENIGN`) | 99.71% | 98.99% | **0.9935** | 37,500 |
| **`probe`** (`PortScan`) | 99.91% | 99.98% | **0.9995** | 23,840 |
| **`r2l`** (FTP/SSH-Patator, Web Attacks) | 97.43% | 99.33% | **0.9837** | 2,402 |
| **`u2r`** (Bot, Infiltration) | 60.35% | 92.33% | **0.7299** | 300 |

> **Honest class caveat:** `u2r` (Bot/Infiltration) has lower precision (`60.35%`) because it has only `2,002` total flows (`300` in test) and overlaps with normal HTTP/TLS flows on common ports.

### Autoencoder & Hybrid Pipeline on Holdout Test Set

Live rare-class probability overrides are **disabled** (`class_thresholds = {}`). The Autoencoder was trained strictly on **`175,000` real CICIDS2017 `BENIGN` training flows** (zero synthetic normal rows) with threshold **`0.059652`** selected at the **99th percentile of real `BENIGN` validation flows**.

| Pipeline | Metric | Value |
| :--- | :--- | :---: |
| **Autoencoder** (threshold `0.059652`, real val `BENIGN`) | Test ROC-AUC | **0.9133** |
| **Autoencoder** (binary anomaly detection) | Test Recall / Precision / FPR | 26.08% / 98.39% / **0.95%** |
| **Hybrid (`xgboost_cicids2017` + Autoencoder)** | Binary Accuracy | **99.30%** |
| **Hybrid (`xgboost_cicids2017` + Autoencoder)** | Binary Precision / Recall / F1 | **99.12% / 99.87% / 0.9950** (FPR **1.97%**) |

### Modern Normal Protocol Checks (via Live `FlowAggregator`)

Replayed as realistic Ethernet TCP/UDP packet sequences (zero-payload handshake/FIN, `MSS <= 1460` segments, exact DNS/NTP UDP payloads) through `FlowAggregator` into the live `cicids2017_live_21` model:

| Protocol Flow | Hybrid Verdict | XGBoost Pred | AE MSE vs Threshold (`0.05965`) |
| :--- | :---: | :---: | :---: |
| **HTTPS browse (`TCP 443`)** | **`normal`** | `normal` (100.0%) | `0.01373` |
| **HTTP web (`TCP 80`)** | **`normal`** | `normal` (99.6%) | `0.03019` |
| **SSH interactive (`TCP 22`)** | **`normal`** | `normal` (88.6%) | `0.01800` |
| **DNS query (`UDP 53`)** | **`normal`** | `normal` (100.0%) | `0.00051` |
| **NTP sync (`UDP 123`)** | **`normal`** | `normal` (100.0%) | `0.00149` |
| HTTPS download `1.4 MB` *(uniform replay)* | `Zero-Day Anomaly` | `normal` (99.7%) | `0.15354` |
| HTTPS download `15 MB` *(uniform replay)* | `Zero-Day Anomaly` | `normal` (99.8%) | `0.32617` |
| HTTPS download `50 MB` *(uniform replay)* | `Zero-Day Anomaly` | `normal` (99.8%) | `0.46683` |

On **real** `Monday-WorkingHours` `BENIGN` large downloads:
- **`≥ 1 MB` (`415` flows):** **93.5%** pass the strict Autoencoder (`median=0.0169`, `p90=0.0386` vs `0.05965`).
- **`≥ 10 MB` (`26` flows):** `53.8%` are flagged as anomalies (`median=0.0675`) simply because CICIDS2017 contains only `26` `≥ 10 MB` flows out of `529,918`.

To calibrate the Autoencoder on your own real recorded normal network traffic:

```bash
python training/calibrate_normal_traffic.py --pcap path/to/your_normal_browsing.pcap
```

### Original PCAP vs Official `CICFlowMeter` CSV Audit (`training/compare_pcap_vs_csv.py`)

Tested on a genuine **15.1 MB prefix** of the original `Monday-WorkingHours.pcap` (`24,582` real packets, `1,492` flows) matched strictly by canonical 5-tuple + exact packet count + duration (`<=5%` or `50µs`) against the official `Monday_traffic_labels.parquet` (`529,918` rows):

- **Matched TCP flows (`n = 25`):** `Flow Duration`, `Total Fwd/Bwd Packets`, `Total Length of Fwd`, `Fwd Min/Max`, `Bwd Min`, and `Flow IAT Mean` are **100.0% exact (`0.00%` median error)**. `Total Length of Bwd` is `76.0%` exact (`100.0%` within 5%); `Bwd Max` is `80.0%` exact.
- **Matched UDP flows (`n = 1,181`):** Packet counts are **100.0% exact**; byte lengths are **`98.8–99.3%` exact**; duration/IAT are **`97.3–97.5%` exact**.
- **Two confirmed `CICFlowMeter` quirks that hurt generalization:**
  1. **`Average Packet Size` bug:** `1.1%` exact on UDP (`13.75%` median relative error) because `CICFlowMeter` double-counts the first packet's payload length in that average (e.g., NTP `51.00` vs true `48.00`).
  2. **6-byte Ethernet padding + LAN RTT shortcut on `PortScan`:** Real `Friday-PortScan` CSVs (`158,930` rows) have `Bwd Packet Length Min = Max = 6.0` (6-byte Ethernet trailer padding on 60-byte `RST+ACK` replies) and median `Flow Duration = 47 µs`, which became XGBoost's #1 feature (`25.15%` importance). In our replay tests:
     - `S → RA` at `47 µs` with `6B` padding: **`PROBE` (`100.0%`)**
     - `SYN flood pileup`: **`DOS` (`98.9%`)**
     - `S → RA` at `1 ms` (WAN RTT) on ports `20–59`: **missed (`normal`)** — clear evidence of lab-capture overfitting; do **not** claim 99% live accuracy.

### Inference Throughput Benchmark (CPU, 96 Completed Flows)

| Mode | Latency / Flow | Throughput | Speedup |
| :--- | :---: | :---: | :---: |
| Single-flow (`predict_packet` loop) | 124.54 ms | 8.0 flows/sec | 1.0× |
| Batched (`predict_batch`, `batch_size=32`) | 2.79 ms | 358.2 flows/sec | **44.6×** |
| Batched (`predict_batch`, `batch_size=96`) | 1.62 ms | 618.9 flows/sec | **77.1×** |

*(All CICIDS2017 metrics above are generated directly by `python training/train_cicids2017.py` and saved to `reports/metrics_summary.json`.)*

---

## 📂 Folder Structure

```
RNIDS/
├── app/
│   ├── api/                 # FastAPI REST API endpoints
│   │   ├── auth.py          # JWT Login & user endpoints
│   │   ├── predict.py       # Real-time ML inference endpoint
│   │   ├── alerts.py        # Security alerts & export endpoints
│   │   ├── packets.py       # Raw packet log endpoints
│   │   ├── capture.py       # Packet sniffer/simulator controller
│   │   ├── statistics.py    # Statistics & system metrics
│   │   └── logs.py          # Diagnostic logs endpoint
│   ├── config/              # Application settings (Pydantic)
│   ├── database/            # SQLAlchemy database connection & ORM models
│   ├── ml/                  # Machine learning models (RF, Autoencoder, Pipeline)
│   ├── packet_capture/      # Scapy live sniffer & synthetic traffic simulator
│   ├── preprocessing/       # NSL-KDD dataset cleaning, encoding & scaling
│   ├── services/            # Risk scoring, alert triggering & export services
│   ├── utils/               # Logger & Security JWT helpers
│   └── main.py              # FastAPI application entry point
├── datasets/                # NSL-KDD dataset download & synthetic fallback scripts
├── models/                  # Saved binary model artifacts (.pkl, .keras)
├── training/                # Execution script for training models
├── reports/                 # Evaluation summary reports (metrics_summary.json)
├── logs/                    # Rotating system log files
├── tests/                   # Pytest automated test suite
├── frontend/                # Vite + React + Tailwind CSS dashboard
├── Dockerfile               # Production Docker container build script
├── docker-compose.yml       # Docker Compose orchestration
├── requirements.txt         # Python dependencies
├── README.md                # Project documentation
├── .gitignore               # Git ignore rules
└── LICENSE                  # MIT License
```

---

## 🚀 Quickstart Guide

### Prerequisites
- **Python 3.11** installed.
- **Node.js 18+** & **npm** installed (for frontend).
- **Git** installed.

---

### Step 1: Clone Repository & Setup Environment

```bash
git clone https://github.com/Mehak-456/Intrusion-Detection.git
cd Intrusion-Detection
```

Copy `.env.example` to `.env` and set a strong `SECRET_KEY` and `ADMIN_PASSWORD` (no default passwords are hardcoded):

```bash
cp .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

**Quick setup (Windows — recommended):**

```powershell
.\setup.ps1
```

Or manually create a virtual environment and activate it:

```bash
# Windows
python -m venv venv
venv\Scripts\activate

# Linux / MacOS
python3 -m venv venv
source venv/bin/activate
```

---

### Step 2: Install Python Dependencies

```bash
pip install -r requirements.txt
```

---

### Step 3: Train Machine Learning Models

Run the training pipeline script. It will automatically download the NSL-KDD dataset (or generate a local sample dataset if offline), train the Random Forest & Autoencoder models, and save artifacts in `models/`:

```bash
python training/train_models.py
```

---

### Step 4: Start FastAPI Backend Server

**Option A — One command (starts backend + dashboard):**

```powershell
.\run.ps1
# or double-click run.bat
```

**Option B — Manual start:**

```bash
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

- API Base URL: `http://127.0.0.1:8000`
- Interactive Swagger OpenAPI Docs: `http://127.0.0.1:8000/docs`

---

### Step 5: Start React Frontend Dashboard

Open a second terminal window:

```bash
cd frontend
npm install
npm run dev
```

Open your web browser at `http://localhost:5173`.

- **Credentials**:
  - Set `ADMIN_PASSWORD` (and optionally `ANALYST_PASSWORD`) in your `.env` or hosting environment variables before starting on a fresh database.
  - No default `admin/admin123` password is seeded or pre-filled on the login page.
  - Self-registration via **Sign Up** always assigns the least-privilege `analyst` role.

---

## 🐳 Running with Docker

You can run the entire backend and model engine using Docker Compose with a single command:

```bash
docker compose up --build
```

---

## 🧪 Automated Testing

To run the automated test suite verifying REST API endpoints, ML inference, and risk scoring:

```bash
pytest
```

---

## 📸 Dashboard Screenshots

Screenshots of the live dashboard can be saved under `docs/screenshots/` and embedded here, or explored directly in the [Live Demo](https://intrusion-detection-8afm.vercel.app/).

---

## 🎓 Known Limitations & Interview Talking Points

1. **Why Real CICIDS2017 + Shared `FlowAggregator`?**
   - Earlier versions used NSL-KDD (1999 dataset), which flagged normal HTTPS, SSH, and NTP flows because those protocols were rare or mostly attacks in `KDDTrain+`. Retraining on the 8 official CICIDS2017 CSVs (`807,646` flows) with exact payload-byte flow stats (`cicids2017_live_21`) raises holdout accuracy to **`99.59%`** (`0.9961` W-F1, `0.9410` M-F1) and makes **HTTPS, HTTP, SSH, DNS, and NTP** all classify as `normal`.
   - The 6 binary `*_Flag Count` columns from CICIDS2017 are excluded because CICFlowMeter's original CSV export records them inconsistently with standard TCP state tracking (`PSH=1, ACK=0` on 131k+ benign flows vs `PSH=1, ACK=1` on 13).
2. **Remaining Honest Limitations**
   - **`u2r` (Bot/Infiltration) precision (`60.35%`)** is lower than other classes because it has only `2,002` total flows (`300` test support).
   - **Very large downloads (`≥ 10 MB`)**: XGBoost classifies them as `normal` (`99.7%–99.8%`), while the strict 99th-percentile Autoencoder (`0.059652`) can flag rare `10,000+`-packet tail flows (even `53.8%` of the 26 real `≥ 10 MB` flows in `Monday-WorkingHours` trigger it; `93.5%` of real `≥ 1 MB` flows pass cleanly).
   - **Synthetic simulation vs live capture**: Cloud deployment (`Render`) runs `SIMULATION_MODE=true`; live Scapy capture requires admin/root + Npcap/libpcap. `LivePacketSniffer.start()` verifies the thread initializes and stays alive without error before reporting success.
   - **Alert Grouping:** Port scans group by `(src_ip, dst_ip, attack_type)` and distributed DoS/SYN floods group by `("*", dst_ip, attack_type)` (ignoring source IP) over a 60s window so 300- or 1,000-source floods create 1 grouped alert instead of flooding the dashboard.
3. **Authentication, Password Rotation, RBAC & CORS Hardening**
   - `SECRET_KEY`, `ADMIN_PASSWORD`, and `ANALYST_PASSWORD` are loaded strictly from environment variables (no hardcoded secrets or pre-filled login forms).
   - If an existing database still has the legacy insecure `admin123` / `analyst123` password, startup automatically rotates it when `ADMIN_PASSWORD` / `ANALYST_PASSWORD` is provided (or logs a `CRITICAL` security warning if unset).
   - CORS allows only explicit trusted origins from `CORS_ORIGINS` (no wildcard `*.vercel.app` regex).
4. **Risk Engine & False Alarm Reduction**
   - Model confidence weight is applied **only to attack/anomaly classes**. Normal traffic (even on SSH port 22 or DNS port 53) stays `Low` risk (`≤ 30`) and does not generate alerts.
   - Simulator normal traffic values match real `KDDTrain+` normal distributions so synthetic normal traffic stays `normal`.
5. **Memory-Safe Live Packet Capture**
   - Live Scapy capture uses bounded `OrderedDict` flow tables and `collections.deque` rolling windows to avoid unbounded memory growth. In cloud/no-admin environments, the simulator provides clearly labeled synthetic traffic.
6. **CI & Reproducibility**
   - Exact library versions are pinned in `requirements.txt`. GitHub Actions (`.github/workflows/ci.yml`) runs `pytest -v` (including auth, RBAC, CORS origin rejection, hybrid decision, risk, flow extraction, normal traffic false-alarm checks, and isolated `tmp_path` ML tests) and `npm run build` on every push and pull request.

---

## 📄 License

Distributed under the MIT License. See `LICENSE` for details.
