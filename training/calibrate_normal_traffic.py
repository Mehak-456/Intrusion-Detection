"""
Real-Traffic Autoencoder Calibration Script for RNIDS.
Requires a real recorded normal-traffic PCAP file (`--pcap`) — NO synthetic/made-up normal
traffic is ever injected.

Extracts bidirectional connections using the exact same shared `FlowAggregator` used in
live capture, retrains the Autoencoder on those real normal flows (optionally mixed with
real CICIDS2017 BENIGN validation flows), and updates the threshold strictly on a held-out
validation split.

Usage:
  python training/calibrate_normal_traffic.py --pcap path/to/your_normal_browsing.pcap
"""

import argparse
import os
import sys
import numpy as np
from sklearn.model_selection import train_test_split

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

if not os.getenv("SECRET_KEY"):
    os.environ["SECRET_KEY"] = "training-ephemeral-key-not-used-for-auth"

from app.preprocessing.preprocessor import preprocessor
from app.packet_capture.flow_aggregator import FlowAggregator
from app.ml.autoencoder import AutoencoderModel


def calibrate_from_real_pcap(pcap_path: str, percentile: float = 99.0) -> None:
    if not os.path.exists(pcap_path):
        raise FileNotFoundError(f"PCAP file not found: {pcap_path}")
    if not preprocessor.load_artifacts():
        raise RuntimeError("No trained preprocessor found in models/. Run training/train_cicids2017.py first.")

    print(f"[Calibrate] Extracting REAL normal flows from {pcap_path} via shared FlowAggregator...")
    agg = FlowAggregator(idle_timeout=15.0, syn_timeout=3.0, active_timeout=60.0)
    flows = agg.extract_from_pcap(pcap_path)
    if len(flows) < 50:
        raise ValueError(f"Need at least 50 real flows to calibrate safely; got {len(flows)}.")

    X = preprocessor.transform_batch(flows)
    X_tr, X_val = train_test_split(X, test_size=0.25, random_state=42)
    print(f"[Calibrate] Retraining Autoencoder on {len(X_tr)} real train flows (val={len(X_val)})...")
    ae = AutoencoderModel(input_dim=X.shape[1])
    info = ae.train_on_normal(X_tr, X_val_normal=X_val, epochs=20, batch_size=128, percentile=percentile, save=True)
    print(f"[Calibrate] Done. Real-traffic threshold ({percentile}th val pct) = {info['threshold']:.6f}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Calibrate RNIDS Autoencoder on a real normal-traffic PCAP")
    parser.add_argument("--pcap", required=True, help="Path to recorded normal-traffic PCAP file")
    parser.add_argument("--percentile", type=float, default=99.0, help="Validation normal MSE percentile threshold")
    args = parser.parse_args()
    calibrate_from_real_pcap(args.pcap, percentile=args.percentile)
