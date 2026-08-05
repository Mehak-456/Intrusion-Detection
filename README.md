# Real-Time Network Intrusion Detection System (RNIDS)

[![Python 3.11](https://img.shields.io/badge/Python-3.11-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.109-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-18.2-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://reactjs.org)
[![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-1.4-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white)](https://scikit-learn.org)
[![TensorFlow](https://img.shields.io/badge/TensorFlow-2.15-FF6F00?style=for-the-badge&logo=tensorflow&logoColor=white)](https://tensorflow.org)
[![Docker](https://img.shields.io/badge/Docker-Compatible-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://docker.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](LICENSE)

---

## 📌 Project Overview

**Real-Time Network Intrusion Detection System (RNIDS)** is an end-to-end, hybrid machine learning and deep learning cybersecurity solution designed to capture network traffic, engineer flow features, classify signature threats (DoS, Probe, R2L, U2R), and detect unknown zero-day anomalies in real time.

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
   - **Random Forest**: Supervised multi-class classification for known attack categories (`DoS`, `Probe`, `R2L`, `U2R`) achieving >98% accuracy.
   - **Deep Autoencoder**: Unsupervised neural network trained strictly on normal traffic to detect zero-day threats via reconstruction Mean Squared Error (MSE) thresholding (95th percentile).
2. **Dual-Mode Packet Capture Engine**:
   - **Live Scapy Sniffer**: Captures live network interface packets.
   - **Real-Time Traffic Simulator**: Generates realistic synthetic web traffic and attack streams for zero-dependency, 100% demoable operation on any Windows/Linux OS without needing elevated Administrator privileges.
3. **Dynamic Risk Assessment (0–100 Scale)**:
   - Evaluates ML confidence, Autoencoder MSE reconstruction ratio, target port vulnerability (e.g., SSH, RDP, FTP), and payload length to calculate risk scores and severity levels (`Low 0-30`, `Medium 31-70`, `High 71-100`).
4. **FastAPI Backend & Interactive Swagger Docs**:
   - REST endpoints for real-time packet evaluation (`/predict`), alerts (`/alerts`), live capture controls (`/capture`), statistical counters (`/statistics`), and JWT login (`/auth/login`).
5. **Modern React Dashboard**:
   - Built with React, Vite, Tailwind CSS, and Recharts. Includes active risk gauges, live traffic graphs, threat timeline, alert management modal, and system health monitors.
6. **Data Export & Reporting**:
   - Download security incident reports in **CSV** and **JSON** formats with actionable mitigation recommendations.
7. **Docker Containerization**:
   - One-command deployment using Docker Compose (`docker compose up --build`).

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
git clone https://github.com/your-username/RNIDS.git
cd RNIDS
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

- **Demo Credentials**:
  - Username: `admin` | Password: `admin123`
  - Username: `analyst` | Password: `analyst123`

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

## 🎓 Interview Explanation & Technical Defense Guide

When presenting this project during technical interviews or college viva examinations:

1. **Why Hybrid ML?**
   - Signature detection (Random Forest) is exceptionally fast and accurate (>98%) for known attack patterns, but cannot catch novel threats.
   - Deep Autoencoders excel at anomaly detection by learning normal traffic patterns. Unusually high reconstruction error (MSE > 95th percentile threshold) flags unknown zero-day attacks.
2. **How does the Risk Engine work?**
   - It combines prediction probability, reconstruction loss ratio, vulnerability of target port (e.g. SSH 22, RDP 3389), and payload length into a weighted formula outputting a normalized 0-100 score.
3. **How is packet capture handled without admin rights?**
   - The system features a dual-mode engine: Scapy live capture (when Npcap/admin is present) and an active Traffic Simulator that streams realistic flow packets for 100% demo reliability.

---

## 📄 License

Distributed under the MIT License. See `LICENSE` for details.
