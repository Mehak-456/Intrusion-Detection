"""Runs a recorded .pcap through the live pipeline and reports how many connections are flagged.

  python training/evaluate_pcap.py captures/test_normal.pcap

On a recording of normal use, every flagged connection is a false alarm.
"""
import argparse
import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.ml.pipeline import pipeline
from app.packet_capture.flow_aggregator import FlowAggregator

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("pcap")
args = parser.parse_args()

if not pipeline.load_pipeline():
    raise SystemExit("Models could not be loaded.")
flows = FlowAggregator(ignore_ports={8000, 5173}).extract_from_pcap(args.pcap)
if not flows:
    raise SystemExit("No TCP or UDP connections found in this file.")

results = pipeline.predict_batch(flows)
flagged = [(f, r) for f, r in zip(flows, results) if r["is_threat"]]
print(f"Connections: {len(flows)}")
print(f"Flagged:     {len(flagged)} ({100 * len(flagged) / len(flows):.1f}%)")
print("By verdict:", dict(collections.Counter(r["final_classification"] for r in results)))
ports = collections.Counter(f.get("dst_port") for f, _ in flagged)
print("Most flagged destination ports:", ports.most_common(8))
