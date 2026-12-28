# Live detection guide (Windows)

Run these from the project folder. Live capture needs Npcap (https://npcap.com) and PowerShell opened **as Administrator**.
Monitor and test only machines and networks that you own or have permission to test.

## 1. Choose the network adapter
    .\venv\Scripts\python training\record_traffic.py --list
Add the adapter name to `.env`, for example `CAPTURE_INTERFACE=Wi-Fi`.

## 2. Start live mode
Start the backend and frontend, open the Live Traffic page and start **Live** capture.

## 3. Measure false alarms
Record two separate sessions of normal use: browsing, downloads, video, calls, SSH.

    .\venv\Scripts\python training\record_traffic.py --minutes 30 --out captures\normal.pcap
    .\venv\Scripts\python training\record_traffic.py --minutes 10 --out captures\test_normal.pcap
    .\venv\Scripts\python training\evaluate_pcap.py captures\test_normal.pcap

Write down the "Flagged" percentage.

## 4. Calibrate, then compare
    .\venv\Scripts\python training\calibrate_normal_traffic.py --pcap captures\normal.pcap
    .\venv\Scripts\python training\evaluate_pcap.py captures\test_normal.pcap

Restart the backend. Keep the new model only if false alarms fall **and** step 5 still passes.
To go back: `python training\calibrate_normal_traffic.py --restore`

## 5. Verify detection
From a second machine or a VM that you own, run `nmap` against this computer while live capture runs.
Check that an alert appears. Loopback scans of 127.0.0.1 may not be captured.

## Limits
The classifier is trained on NSL-KDD, which is old. This is a prototype and not a replacement for a mature IDS.
An experiment with CICIDS2017 scored well offline but performed poorly on replayed live-style traffic, so it was not shipped.

Never commit recordings: they can contain private data.
