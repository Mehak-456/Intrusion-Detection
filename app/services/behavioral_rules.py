"""
Behavioral Connection-Window Detectors for RNIDS.
Supplements the real CICIDS2017 ML classifier with protocol-level attack invariants
that do NOT depend on lab-specific LAN RTTs or Ethernet trailer padding:

1. Port Scan (`PROBE`): >= 15 unique destination ports from one source to one target
   within 10s (short/unanswered/reset probe flows). Works at any RTT (47us, 1ms, 50ms)
   and whether or not 6-byte Ethernet trailer padding is present.
2. Distributed SYN Flood (`DOS`): >= 20 unanswered SYN (`S0`) flows targeting one host
   within 10s (any number of source IPs), or `close_reason == "syn_flood_pileup"`.
3. Auth Brute Force (`R2L`): >= 8 connections from one source to an authentication port
   (FTP 21, SSH 22, Telnet 23, RDP 3389) on the same target within 30s — leaves normal
   interactive SSH/FTP sessions (1-3 connections) untouched.

Memory is strictly bounded via capped OrderedDicts and sliding-window deques.
"""

import time
from collections import OrderedDict, deque
from typing import Any, Deque, Dict, Optional, Tuple

AUTH_PORTS = {21, 22, 23, 3389}

SCAN_WINDOW_SEC = 10.0
SCAN_UNIQUE_PORTS_THRESHOLD = 15

SYN_WINDOW_SEC = 10.0
SYN_FLOOD_FLOW_THRESHOLD = 20

BRUTE_WINDOW_SEC = 30.0
BRUTE_CONN_THRESHOLD = 8

MAX_TRACKED_KEYS = 5000
MAX_EVENTS_PER_KEY = 500

# Key -> deque[(ts, detail)]
_scan_history: "OrderedDict[Tuple[str, str], Deque[Tuple[float, int]]]" = OrderedDict()
_syn_history: "OrderedDict[str, Deque[float]]" = OrderedDict()
_auth_history: "OrderedDict[Tuple[str, str, int], Deque[float]]" = OrderedDict()


def reset_behavioral_state() -> None:
    """Clears all rolling behavioral detector windows (used by unit tests)."""
    _scan_history.clear()
    _syn_history.clear()
    _auth_history.clear()


def _get_or_create_deque(cache: OrderedDict, key: Any) -> Deque:
    if key in cache:
        cache.move_to_end(key)
        return cache[key]
    if len(cache) >= MAX_TRACKED_KEYS:
        cache.popitem(last=False)
    dq: Deque = deque(maxlen=MAX_EVENTS_PER_KEY)
    cache[key] = dq
    return dq


def _prune_ts_deque(dq: Deque, cutoff: float) -> None:
    while dq:
        head = dq[0]
        ts = head[0] if isinstance(head, tuple) else head
        if ts < cutoff:
            dq.popleft()
        else:
            break


def evaluate_behavioral_rules(raw_flow: Dict[str, Any], now: Optional[float] = None) -> Optional[Dict[str, Any]]:
    """Checks a completed/expired flow against behavioral scan, flood, and brute-force rules.

    Returns `{"label": "PROBE"|"DOS"|"R2L", "confidence": float, "reason": str}` when triggered,
    or `None` when the flow shows no multi-flow behavioral attack pattern.
    """
    ts = float(now if now is not None else raw_flow.get("timestamp") or time.time())
    src_ip = str(raw_flow.get("src_ip", "") or "")
    dst_ip = str(raw_flow.get("dst_ip", "") or "")
    dst_port = int(raw_flow.get("dst_port", raw_flow.get("Destination Port", 0)) or 0)
    proto = str(raw_flow.get("protocol_type", raw_flow.get("protocol", "")) or "").lower()
    flag = str(raw_flow.get("flag", "") or "").upper()
    close_reason = str(raw_flow.get("close_reason", "") or "").lower()
    fwd_pkts = float(raw_flow.get("Total Fwd Packets", raw_flow.get("packet_count", 0)) or 0)
    bwd_pkts = float(raw_flow.get("Total Backward Packets", 0) or 0)

    if not dst_ip:
        return None

    # 1. Immediate SYN flood pileup emitted by FlowAggregator
    if close_reason == "syn_flood_pileup":
        return {
            "label": "DOS",
            "confidence": 0.99,
            "reason": f"SYN flood pileup targeting {dst_ip}:{dst_port}",
        }

    # 2. Rolling unanswered-SYN flood tracker (ignores src_ip for distributed floods)
    if proto == "tcp" and flag in ("S0", "RSTOS0") and dst_ip:
        dq_syn = _get_or_create_deque(_syn_history, dst_ip)
        _prune_ts_deque(dq_syn, ts - SYN_WINDOW_SEC)
        dq_syn.append(ts)
        if len(dq_syn) >= SYN_FLOOD_FLOW_THRESHOLD:
            return {
                "label": "DOS",
                "confidence": 0.95,
                "reason": f"{len(dq_syn)} unanswered SYNs to {dst_ip} in {int(SYN_WINDOW_SEC)}s",
            }

    # 3. Port scan tracker: many distinct destination ports from one src -> one dst
    #    Only track probe-like short/rejected/unanswered flows (not normal browser fan-out)
    is_probe_like = (
        flag in ("S0", "REJ", "RSTR", "RSTO", "RSTOS0", "OTH")
        or close_reason in ("rst", "syn_timeout")
        or (fwd_pkts <= 2 and bwd_pkts <= 2)
    )
    if src_ip and dst_port > 0 and is_probe_like:
        scan_key = (src_ip, dst_ip)
        dq_scan = _get_or_create_deque(_scan_history, scan_key)
        _prune_ts_deque(dq_scan, ts - SCAN_WINDOW_SEC)
        dq_scan.append((ts, dst_port))
        unique_ports = len({p for _, p in dq_scan})
        if unique_ports >= SCAN_UNIQUE_PORTS_THRESHOLD:
            return {
                "label": "PROBE",
                "confidence": 0.95,
                "reason": f"{unique_ports} unique ports scanned on {dst_ip} in {int(SCAN_WINDOW_SEC)}s",
            }

    # 4. Auth brute-force tracker (SSH 22, FTP 21, Telnet 23, RDP 3389)
    if src_ip and dst_port in AUTH_PORTS and proto in ("tcp", ""):
        auth_key = (src_ip, dst_ip, dst_port)
        dq_auth = _get_or_create_deque(_auth_history, auth_key)
        _prune_ts_deque(dq_auth, ts - BRUTE_WINDOW_SEC)
        dq_auth.append(ts)
        if len(dq_auth) >= BRUTE_CONN_THRESHOLD:
            return {
                "label": "R2L",
                "confidence": 0.90,
                "reason": f"{len(dq_auth)} rapid auth connections to {dst_ip}:{dst_port} in {int(BRUTE_WINDOW_SEC)}s",
            }

    return None
