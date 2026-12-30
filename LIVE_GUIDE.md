# Live Detection & Model Switching Guide (Windows)

Run these commands from the project folder. Live capture needs **Npcap** (https://npcap.com) and PowerShell opened **as Administrator**.
Monitor and test **only** machines and networks that you own or have permission to test.

---

## 0. Import & Switch Models (Kaggle CICIDS2017 → Local)
**Never download the ~51 GB CICIDS2017 PCAPs to your laptop.** Train in **Kaggle** using [training/cicids2017_kaggle_pipeline.ipynb](training/cicids2017_kaggle_pipeline.ipynb) and download only the small `rnids_cicids2017_bundle.zip` (~30–65 MB).

1. Check model status and confirm `models_backup/` exists:
   ```powershell
   .\venv\Scripts\python scripts\manage_models.py --status
   .\venv\Scripts\python scripts\manage_models.py --backup
   ```
2. Safely import the Kaggle bundle into `models_cicids2017/` and `reports/`:
   ```powershell
   .\venv\Scripts\python scripts\manage_models.py --import-zip C:\path\to\rnids_cicids2017_bundle.zip
   ```
3. Switch the active model directory in `.env` (keep `models` as default for NSL-KDD):
   ```powershell
   .\venv\Scripts\python scripts\manage_models.py --switch models_cicids2017
   ```
   To switch back to the original NSL-KDD models at any time:
   ```powershell
   .\venv\Scripts\python scripts\manage_models.py --switch models
   ```
4. Restart the backend after switching. The **Model Performance** page automatically loads the report matching `MODEL_DIR` (and displays `ctu_idseval6_eval.json` if present).

---

## 1. Choose the network adapter
```powershell
.\venv\Scripts\python training\record_traffic.py --list
```
Add the exact adapter name to `.env`, for example:
```env
CAPTURE_INTERFACE=Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter
```

---

## 2. Start the backend & dashboard in live mode
Start the app (`.\run.ps1` in **Administrator PowerShell**), sign in as `admin`, open **Live Traffic**, and click **Start Live Scapy**.

---

## 3. Measure false alarms during normal browsing
Record two separate sessions of normal use (browsing, downloads, video, calls, SSH):
```powershell
.\venv\Scripts\python training\record_traffic.py --minutes 30 --out captures\normal.pcap
.\venv\Scripts\python training\record_traffic.py --minutes 10 --out captures\test_normal.pcap
.\venv\Scripts\python training\evaluate_pcap.py captures\test_normal.pcap
```
Write down the **Flagged** percentage and the most flagged destination ports.

*(Optional calibration for the NSL-KDD model:)*
```powershell
.\venv\Scripts\python training\calibrate_normal_traffic.py --pcap captures\normal.pcap
.\venv\Scripts\python training\evaluate_pcap.py captures\test_normal.pcap
```
To restore the previous NSL-KDD autoencoder: `python training\calibrate_normal_traffic.py --restore`

---

## 4. Verify detection with an `nmap` scan
From a **second machine or VM that you own**, run `nmap` against this laptop's LAN IP while live capture is running, for example:
```bash
nmap -sS -p 1-1000 <YOUR_LAPTOP_LAN_IP>
```
Check the **Alerts** and **Live Traffic** pages to confirm an alert appears (expect `PORTSCAN` / `PROBE` or `Zero-Day Anomaly`). Loopback scans of `127.0.0.1` may not be captured on Windows.

---

## Limits
- This is a **prototype**, not a replacement for a mature production IDS (e.g., Suricata/Zeek).
- The synthetic traffic simulator uses NSL-KDD-matched demo profiles; always use **Live Scapy** or offline PCAP evaluation when testing CICIDS2017 models.
- Never commit `captures/`, `*.pcap`, `.env`, `models_backup/`, or local recordings (they can contain private data).
