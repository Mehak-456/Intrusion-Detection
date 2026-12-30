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

> [!NOTE]
> **Prototype Status:** The supervised classifier is still trained on NSL-KDD (`flow_observable_28`), which does not represent modern encrypted traffic. The Autoencoder is calibrated on `KDDTrain+` normal traffic plus synthetic modern HTTPS/large-download baselines (`training/calibrate_normal_traffic.py`). Treat RNIDS as a **real-time prototype**, not a production-reliable detector, until retrained on CICIDS2017 or your own recorded normal-browsing PCAP (`--pcap`).

Built as a final-year **B.Tech (Artificial Intelligence & Machine Learning)** capstone project, RNIDS combines a **Random Forest Classifier** for known attack signature matching with a **Deep Autoencoder Neural Network** for zero-day reconstruction error anomaly detection. 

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
   - **Supervised Classifier (XGBoost / Random Forest)**: Multi-class classification for known attack categories (`DoS`, `Probe`, `R2L`, `U2R`, `normal`) trained with `log1p` byte/duration scaling and One-Hot Encoding fit strictly on the training split. Model selection compares Random Forest baseline, class-weighted RF, RF + SMOTE (train split only), and weighted XGBoost on a held-out validation split. See **Verified Evaluation Results** below for exact test scores.
   - **Deep Autoencoder**: Unsupervised neural network trained on normal traffic (`109` encoded features; recalibrated on `KDDTrain+` normal plus synthetic modern normal baselines) to detect novel anomalies via reconstruction Mean Squared Error (MSE), with the threshold chosen on a held-out validation set (never the test set).
2. **Connection-Level Dual-Mode Capture & Batched Queue**:
   - **Shared `FlowAggregator` (`app/packet_capture/flow_aggregator.py`)**: Judges **completed/expired connections** (closed via `FIN+FIN`, `RST`, idle timeout, or active timeout), NOT individual packets or half-open handshakes. Counts **completed connections** (not packets) in the rolling 2-second window and 100-connection per-host window.
   - **High-Throughput Queue & Batching (`app/packet_capture/sniffer.py`)**: Scapy capture callback ignores loopback API/dashboard traffic (`8000`, `5173` via BPF + Python filter) and pushes headers into a bounded `queue.Queue`. A background worker runs vectorized `pipeline.predict_batch()` + single DB commit per batch — measured on CPU at **`1.62 ms/flow` (`618.9 flows/sec`, `77.1×` faster than `124.54 ms/flow` single-flow inference)** at batch size 96 (`2.79 ms/flow`, `44.6×` faster at batch size 32).
   - **Real-Time Traffic Simulator**: Generates NSL-KDD-matched flows for zero-permission demos on Windows/Linux/cloud hosts. Clearly labeled as simulated in the UI.
   - **CICIDS2017 Ready (`training/train_cicids2017.py`)**: Supports both PCAP extraction (reusing the exact same `FlowAggregator.extract_from_pcap`) and CICIDS2017 CSV training once the dataset is downloaded locally.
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

## 📊 Verified Evaluation Results (NSL-KDD `KDDTrain+` / `KDDTest+`)

**Feature Schema (`flow_observable_28`):** Uses ONLY the **28 live-observable flow features** (excluding the 13 unobservable host/login content features such as `logged_in`, `hot`, `num_failed_logins`, and `root_shell`) so training and live capture match 1-to-1. Preprocessing: `log1p(duration, src_bytes, dst_bytes)` + `StandardScaler` + `OneHotEncoder(handle_unknown="ignore")`, fit strictly on the 80% training split (`100,778` rows → **`109` encoded features**). Model and threshold selection use the 20% validation split (`25,195` rows); `KDDTest+` (`22,544` rows) is kept untouched until final reporting.

### Classifier Comparison on `KDDTest+`

| Model | Val Macro-F1 | Test Accuracy | Test Weighted F1 | Test Macro F1 | R2L Recall | U2R Recall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `rf_baseline` | 0.9318 | 76.52% | 0.7286 | 0.5179 | 9.26% | 2.50% |
| `rf_class_weight` | 0.9095 | 75.00% | 0.7118 | 0.5037 | 7.26% | 2.50% |
| `rf_smote` (train only) | 0.9622 | 76.49% | 0.7329 | 0.5395 | 12.27% | 5.50% |
| **`xgboost_weighted` (selected)** | **0.9708** | **79.15%** | **0.7611** | **0.5761** | **14.34%** | **8.50%** |

> Rare classes (`R2L`, `U2R`) remain challenging on NSL-KDD `KDDTest+` due to severe class imbalance and novel test attack subtypes not present in `KDDTrain+`.

### Autoencoder & Hybrid Pipeline on `KDDTest+`

Live rare-class probability overrides (`r2l`/`u2r`) are **disabled** (`class_thresholds = {}`) because low thresholds caused normal HTTPS/HTTP flows to be misclassified as `U2R`/`R2L`. The Autoencoder was recalibrated on `KDDTrain+` normal flows + modern normal HTTPS/HTTP/DNS flows including large downloads (`100 KB – 50 MB`) using `training/calibrate_normal_traffic.py` (threshold `0.013221` chosen on held-out validation normal traffic).

| Pipeline | Metric | Value |
| :--- | :--- | :---: |
| **Autoencoder** (threshold `0.013221`, val normal) | Test ROC-AUC | **0.9598** |
| **Autoencoder** (binary anomaly detection) | Test Recall / Precision / FPR | 83.49% / 92.48% / 8.97% |
| **Hybrid (`xgboost_weighted` + Autoencoder, NO rare-class override)** | Binary Accuracy | **89.37%** |
| **Hybrid (`xgboost_weighted` + Autoencoder, NO rare-class override)** | Binary Precision / Recall / F1 | 92.72% / 88.26% / **0.9044** (FPR 9.16%) |
| **Normal `KDDTest+` false `U2R` / `R2L` labels** | False alarms (`9,711` normal) | **3 `U2R` (0.03%) / 2 `R2L` (0.02%)** |
| **Simulated Zero-Day Packet Check** | MSE vs Threshold | `0.06757` > `0.013221` (**Detected**) |

### Modern Normal Traffic Checks (via `FlowAggregator`)

| Flow | Verdict | AE MSE vs Threshold (`0.013221`) |
| :--- | :---: | :---: |
| HTTPS browse (small) | **`normal`** | `0.00142` |
| HTTPS download (`1.4 MB`) | **`normal`** | `0.00150` |
| HTTPS download (`15 MB`) | **`normal`** | `0.00158` |
| HTTPS download (`50 MB`) | **`normal`** | `0.00163` |
| HTTP single isolated web flow | `Zero-Day Anomaly` | `0.02213` *(known NSL-KDD shift)* |

To calibrate on your own real network traffic:

```bash
python training/calibrate_normal_traffic.py --pcap path/to/your_normal_browsing.pcap
```

### Leave-One-Attack-Family-Out (Zero-Day) Evaluation

Each attack family below was completely excluded from training (`KDDTrain+`) before testing detection rate on `KDDTest+`:

| Held-Out Family | Autoencoder Detection Rate | Hybrid Detection Rate |
| :--- | :---: | :---: |
| **`probe`** | 89.5% | **89.5%** |
| **`u2r`** | 78.0% | **80.0%** |

### Inference Throughput Benchmark (CPU, 96 Completed Flows)

| Mode | Latency / Flow | Throughput | Speedup |
| :--- | :---: | :---: | :---: |
| Single-flow (`predict_packet` loop) | 124.54 ms | 8.0 flows/sec | 1.0× |
| Batched (`predict_batch`, `batch_size=32`) | 2.79 ms | 358.2 flows/sec | **44.6×** |
| Batched (`predict_batch`, `batch_size=96`) | 1.62 ms | 618.9 flows/sec | **77.1×** |

*(All values are generated directly by `python training/train_models.py` and saved to `reports/metrics_summary.json`.)*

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

1. **Why Hybrid ML?**
   - The supervised classifier (`xgboost_weighted`, selected over Random Forest variants via validation Macro-F1; stored under the `classifier` key in `reports/metrics_summary.json`) achieves `79.15%` multi-class accuracy on the challenging `KDDTest+` split while identifying known attack signatures (`DoS`, `Probe`, `R2L`, `U2R`).
   - The Deep Autoencoder learns normal traffic reconstruction and flags novel anomalies (`ROC-AUC 0.9598`, catching `89.5%` of held-out `probe` and `78.0%` of held-out `u2r` attacks; hybrid catches `89.5%` of `probe` and `80.0%` of `u2r`). Combined, the hybrid pipeline achieves `89.37%` binary threat accuracy (`0.9044` F1, `9.16%` FPR).
2. **Rare Attack Recall Limitation (Be Honest About This!)**
   - Without low-threshold overrides (which were removed because they misclassified normal HTTPS/HTTP as `U2R`/`R2L`), the supervised classifier alone detects only **`14.34%` of `R2L`** and **`8.50%` of `U2R`** on `KDDTest+`. This is a well-known NSL-KDD limitation caused by extreme class imbalance (only 52 `U2R` rows in `KDDTrain+`) and unseen test attack subtypes.
   - The Autoencoder helps offset novel attacks (catching `89.5%` of held-out `probe` and `78.0%` of held-out `u2r` in leave-one-family-out evaluation; `89.5%` / `80.0%` hybrid), lifting overall hybrid binary F1 to **`0.9044`** (`89.37%` accuracy, `9.16%` FPR).
   - **Alert Grouping:** Port scans group by `(src_ip, dst_ip, attack_type)` and distributed DoS/SYN floods group by `("*", dst_ip, attack_type)` (ignoring source IP) over a 60s window so 300- or 1,000-source floods create 1 grouped alert instead of flooding the dashboard.
   - **Live Capture Verification:** `LivePacketSniffer.start()` verifies the Scapy thread initializes and stays alive without error before reporting success (no false success when libpcap/Npcap is missing).
   - Future work: train on CICIDS2017 PCAPs via `training/train_cicids2017.py` once downloaded locally.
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

## Live detection

See [LIVE_GUIDE.md](LIVE_GUIDE.md) for adapter selection, false-alarm measurement, calibration and testing.
