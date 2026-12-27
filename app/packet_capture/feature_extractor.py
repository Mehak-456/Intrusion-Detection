"""
Packet Feature Extraction Compatibility Wrapper for RNIDS.
Delegates all flow tracking and feature extraction to the shared connection-level FlowAggregator
(`app/packet_capture/flow_aggregator.py`) so live capture and offline extraction never diverge.
"""

from typing import Dict, Any, Optional
from app.packet_capture.flow_aggregator import (
    FlowAggregator,
    parse_scapy_packet_header,
    should_ignore_packet,
)

# Shared module-level aggregator instance
default_aggregator = FlowAggregator()
MAX_FLOW_WINDOW = default_aggregator.flow_window.maxlen
FLOW_WINDOW = default_aggregator.flow_window


def reset_flow_state() -> None:
    """Clears all in-memory flow tracking state."""
    default_aggregator.reset()


def extract_features_from_scapy_packet(packet) -> Optional[Dict[str, Any]]:
    """Processes a live Scapy packet through the shared FlowAggregator.

    Returns a feature dictionary ONLY when the connection completes/closes/resets or times out
    (never emits half-finished handshakes or raw per-packet guesses).
    """
    hdr = parse_scapy_packet_header(packet)
    if hdr is None:
        return None
    return default_aggregator.process_header(hdr)
