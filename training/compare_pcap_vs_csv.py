"""
Compare RNIDS Live `FlowAggregator` Features Against Official CICIDS2017 CICFlowMeter CSV/Parquet.

Processes an original CICIDS2017 PCAP file (or valid prefix slice) using the exact same
`FlowAggregator.extract_from_pcap()` code path used by live capture, matches flows by
canonical 5-tuple (ignoring direction reversal) + closest timestamp / packet count, and
prints exact feature-by-feature differences for all 21 `CICIDS_LIVE_FEATURES`.

Usage:
  python training/compare_pcap_vs_csv.py \
      --pcap datasets/cicids2017/Monday_sample_30mb.pcap \
      --csv datasets/cicids2017/Monday_traffic_labels.parquet
"""

import argparse
import os
import sys
import numpy as np
import pandas as pd

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from app.packet_capture.flow_aggregator import FlowAggregator
from app.preprocessing.preprocessor import CICIDS_LIVE_FEATURES

PROTO_NUM_TO_NAME = {6: "tcp", 17: "udp", 1: "icmp"}


def _canon_5tuple(src_ip, src_port, dst_ip, dst_port, proto):
    a = (str(src_ip).strip(), int(src_port), str(dst_ip).strip(), int(dst_port), str(proto).lower())
    b = (str(dst_ip).strip(), int(dst_port), str(src_ip).strip(), int(src_port), str(proto).lower())
    return a if a <= b else b


def _load_official_table(path: str) -> pd.DataFrame:
    if path.lower().endswith(".parquet"):
        df = pd.read_parquet(path)
    else:
        df = pd.read_csv(path, low_memory=False)
    df.columns = [c.strip() for c in df.columns]

    # Map possible column-name variants from UNB traffic_labels / parquet mirrors
    rename_map = {
        "Src IP": "Source IP",
        "Dst IP": "Destination IP",
        "Src Port": "Source Port",
        "Dst Port": "Destination Port",
        "Total Fwd Packet": "Total Fwd Packets",
        "Total Bwd packets": "Total Backward Packets",
        "Total Length of Fwd Packet": "Total Length of Fwd Packets",
        "Total Length of Bwd Packet": "Total Length of Bwd Packets",
        "Packet Length Mean": "Average Packet Size",
    }
    for old, new in rename_map.items():
        if old in df.columns and new not in df.columns:
            df = df.rename(columns={old: new})
    return df


def compare_pcap_to_csv(pcap_path: str, csv_path: str, active_timeout: float = 120.0, idle_timeout: float = 120.0) -> None:
    print(f"[1/3] Extracting flows from original PCAP with FlowAggregator: {pcap_path}")
    agg = FlowAggregator(active_timeout=active_timeout, idle_timeout=idle_timeout)
    live_flows = agg.extract_from_pcap(pcap_path)
    print(f"      Packets seen: {agg.packets_seen:,}, Live flows extracted: {len(live_flows):,}")
    if not live_flows:
        print("      ERROR: No flows extracted from PCAP.")
        return

    live_by_key = {}
    for f in live_flows:
        k = _canon_5tuple(f["src_ip"], f["src_port"], f["dst_ip"], f["dst_port"], f["protocol_type"])
        live_by_key.setdefault(k, []).append(f)

    print(f"[2/3] Loading official CICFlowMeter reference: {csv_path}")
    df = _load_official_table(csv_path)
    print(f"      Rows: {len(df):,}, Sample columns: {list(df.columns)[:12]}")

    has_ips = all(c in df.columns for c in ("Source IP", "Destination IP", "Source Port", "Protocol"))
    if not has_ips:
        print("      Reference CSV lacks Source IP / Destination IP / Protocol columns; cannot do exact 5-tuple match.")
        print("      Use a CICIDS2017 TrafficLabelling CSV/parquet containing Flow ID & IPs.")
        return

    # Find exact 5-tuple matches (match closest total packet count when multiple flows share a 5-tuple)
    matched_pairs = []
    # Restrict scan to keys present in our PCAP slice
    src_ips = {k[0] for k in live_by_key} | {k[2] for k in live_by_key}
    sub = df[df["Source IP"].astype(str).isin(src_ips) | df["Destination IP"].astype(str).isin(src_ips)]
    print(f"      Candidate CSV rows touching PCAP IPs: {len(sub):,}")

    for _, row in sub.iterrows():
        proto_raw = row["Protocol"]
        try:
            proto_name = PROTO_NUM_TO_NAME.get(int(proto_raw), str(proto_raw).lower())
        except Exception:
            proto_name = str(proto_raw).lower()
        k = _canon_5tuple(row["Source IP"], row["Source Port"], row["Destination IP"], row["Destination Port"], proto_name)
        cands = live_by_key.get(k)
        if not cands:
            continue
        csv_pkts = float(row.get("Total Fwd Packets", 0)) + float(row.get("Total Backward Packets", 0))
        # Pick best candidate with closest total packet count (and skip truncated shutdown flows unless close)
        best = min(cands, key=lambda lf: abs((lf["Total Fwd Packets"] + lf["Total Backward Packets"]) - csv_pkts))
        live_pkts = best["Total Fwd Packets"] + best["Total Backward Packets"]
        matched_pairs.append((best, row, abs(live_pkts - csv_pkts)))

    print(f"[3/3] Exact 5-tuple matches found: {len(matched_pairs):,}")
    if not matched_pairs:
        return

    # Prefer completed matches (exact or close packet count) so slice cutoff doesn't skew everything
    complete = [(lf, row) for lf, row, dp in matched_pairs if dp == 0]
    print(f"      Matches with EXACT same total packet count: {len(complete):,} / {len(matched_pairs):,}")
    use_pairs = complete if len(complete) >= 20 else [(lf, row) for lf, row, _ in matched_pairs]
    label = "EXACT-PKT-COUNT MATCHES" if len(complete) >= 20 else "ALL 5-TUPLE MATCHES"

    print(f"\n=== FEATURE-BY-FEATURE COMPARISON ({label}, n={len(use_pairs):,}) ===")
    print(f"{'Feature':28s} | {'Exact%':>7s} | {'<=5%':>7s} | {'MedAbsDiff':>12s} | {'MedRelErr%':>10s}")
    print("-" * 78)
    for feat in CICIDS_LIVE_FEATURES:
        if feat not in df.columns:
            print(f"{feat:28s} | (missing in reference CSV)")
            continue
        live_vals = np.array([float(lf.get(feat, 0.0)) for lf, _ in use_pairs], dtype=np.float64)
        csv_vals = np.array([
            float(pd.to_numeric(row.get(feat, 0.0), errors="coerce") or 0.0) for _, row in use_pairs
        ], dtype=np.float64)
        csv_vals = np.nan_to_num(csv_vals, nan=0.0, posinf=0.0, neginf=0.0)
        abs_diff = np.abs(live_vals - csv_vals)
        denom = np.maximum(np.abs(csv_vals), 1e-9)
        rel_err = np.where(np.abs(csv_vals) > 0, abs_diff / denom, np.where(abs_diff == 0, 0.0, 1.0))

        exact_pct = (abs_diff <= 1e-3).mean() * 100.0
        within5_pct = (rel_err <= 0.05).mean() * 100.0
        print(f"{feat:28s} | {exact_pct:6.1f}% | {within5_pct:6.1f}% | {np.median(abs_diff):12.2f} | {np.median(rel_err)*100:9.2f}%")

    print("\n=== FIRST 3 SAMPLE MATCHED FLOWS (LIVE vs CICFlowMeter CSV) ===")
    for idx, (lf, row) in enumerate(use_pairs[:3], 1):
        print(f"\nSample #{idx}: {lf['src_ip']}:{lf['src_port']} -> {lf['dst_ip']}:{lf['dst_port']} ({lf['protocol_type']}, close={lf['close_reason']})")
        for feat in [
            "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
            "Total Length of Fwd Packets", "Total Length of Bwd Packets",
            "Fwd Packet Length Min", "Fwd Packet Length Max",
            "Bwd Packet Length Min", "Bwd Packet Length Max",
            "Flow Bytes/s", "Flow Packets/s", "Average Packet Size",
        ]:
            if feat in df.columns:
                cv = float(pd.to_numeric(row.get(feat, 0.0), errors="coerce") or 0.0)
                print(f"  {feat:28s}: live={lf[feat]:12.2f}  csv={cv:12.2f}  diff={lf[feat]-cv:12.2f}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Compare FlowAggregator live features against official CICIDS2017 CSV")
    parser.add_argument("--pcap", required=True, help="Path to original CICIDS2017 PCAP file")
    parser.add_argument("--csv", required=True, help="Path to CICIDS2017 TrafficLabelling CSV or parquet with IPs")
    parser.add_argument("--active-timeout", type=float, default=120.0)
    parser.add_argument("--idle-timeout", type=float, default=120.0)
    args = parser.parse_args()
    compare_pcap_to_csv(args.pcap, args.csv, args.active_timeout, args.idle_timeout)
