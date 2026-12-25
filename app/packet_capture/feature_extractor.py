"""
Packet Feature Extraction Utility for RNIDS.
Groups live Scapy IP/TCP/UDP/ICMP packets into bounded bidirectional flows and computes
time-window (2s) and destination-host-window (last 100 connections) statistical features
mapped to the NSL-KDD 41-feature schema.

Memory Safety:
- FLOW_WINDOW is a bounded collections.deque (maxlen=MAX_FLOW_WINDOW) with 2-second expiry.
- ACTIVE_FLOWS is a bounded OrderedDict (max=MAX_ACTIVE_FLOWS) with idle timeout eviction.
- DST_HOST_HISTORY stores per-host bounded deques (maxlen=100) with max host cap.

Note on NSL-KDD schema limits:
Header-only live packet capture cannot inspect application-layer login events or host
shell activity (e.g. `hot`, `num_failed_logins`, `root_shell`, `num_compromised`), so
those content features remain 0. For full flow-native features without schema translation,
consider retraining on CICIDS2017 using CICFlowMeter.
"""

import time
from collections import deque, OrderedDict
from typing import Dict, Any, Tuple

MAX_FLOW_WINDOW = 10000
FLOW_WINDOW_SECONDS = 2.0
MAX_ACTIVE_FLOWS = 10000
FLOW_IDLE_TIMEOUT = 120.0
MAX_DST_HOSTS = 2000
DST_HOST_HISTORY_LEN = 100

# Bounded rolling 2-second window of connection records:
# (timestamp, dst_ip, service, flag_is_serror, flag_is_rerror)
FLOW_WINDOW: deque = deque(maxlen=MAX_FLOW_WINDOW)

# Bounded active bidirectional flow table keyed by canonical 5-tuple
ACTIVE_FLOWS: "OrderedDict[Tuple, Dict[str, Any]]" = OrderedDict()

# Bounded per-destination-host history (last 100 connections)
DST_HOST_HISTORY: "OrderedDict[str, deque]" = OrderedDict()

SERVICE_MAP = {
    20: "ftp_data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain_u",
    79: "finger",
    80: "http",
    110: "pop_3",
    113: "auth",
    143: "imap4",
    443: "http_443",
    8080: "http",
}


def reset_flow_state() -> None:
    """Clears all in-memory flow tracking state (useful for tests and restarts)."""
    FLOW_WINDOW.clear()
    ACTIVE_FLOWS.clear()
    DST_HOST_HISTORY.clear()


def _prune_flow_window(now: float) -> None:
    """Removes expired entries older than FLOW_WINDOW_SECONDS from the front of FLOW_WINDOW."""
    cutoff = now - FLOW_WINDOW_SECONDS
    while FLOW_WINDOW and FLOW_WINDOW[0][0] < cutoff:
        FLOW_WINDOW.popleft()


def _prune_active_flows(now: float) -> None:
    """Evicts idle flows and enforces MAX_ACTIVE_FLOWS bound."""
    cutoff = now - FLOW_IDLE_TIMEOUT
    while ACTIVE_FLOWS:
        oldest_key, oldest_flow = next(iter(ACTIVE_FLOWS.items()))
        if oldest_flow["last_seen"] < cutoff or len(ACTIVE_FLOWS) > MAX_ACTIVE_FLOWS:
            ACTIVE_FLOWS.popitem(last=False)
        else:
            break


def _canonical_flow_key(
    src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: str
) -> Tuple[Tuple, bool]:
    """Returns canonical bidirectional 5-tuple key and True if packet is forward (initiator -> responder)."""
    fwd = (src_ip, src_port, dst_ip, dst_port, protocol)
    rev = (dst_ip, dst_port, src_ip, src_port, protocol)
    if fwd <= rev:
        return fwd, True
    return rev, False


def _derive_kdd_flag(flow: Dict[str, Any], protocol: str) -> str:
    """Derives NSL-KDD connection flag from observed TCP flags on the flow."""
    if protocol != "tcp":
        return "SF"
    flags = flow["flags_seen"]
    has_syn = "S" in flags
    has_ack = "A" in flags
    has_fin = "F" in flags
    has_rst = "R" in flags

    if has_rst:
        if flow["rst_by_initiator"] and not has_syn:
            return "RSTO"
        if flow["rst_by_responder"] and has_syn and not has_ack:
            return "REJ"
        if flow["rst_by_responder"]:
            return "RSTR"
        return "RSTOS0"
    if has_syn and has_ack and has_fin:
        return "SF"
    if has_syn and has_ack:
        return "SF" if (flow["src_bytes"] > 0 and flow["dst_bytes"] > 0) else "S1"
    if has_syn and not has_ack:
        return "S0"
    if has_fin:
        return "SF"
    return "OTH"


def extract_features_from_scapy_packet(packet) -> Dict[str, Any]:
    """Extracts 41-feature NSL-KDD dictionary from a live Scapy packet using real flow aggregation."""
    now = time.time()
    _prune_flow_window(now)
    _prune_active_flows(now)

    src_ip = "0.0.0.0"
    dst_ip = "0.0.0.0"
    src_port = 0
    dst_port = 0
    protocol = "other"
    tcp_flags = ""
    wrong_fragment = 0
    urgent = 0
    pkt_len = len(packet) if hasattr(packet, "__len__") else 0

    if hasattr(packet, "haslayer"):
        if packet.haslayer("IP"):
            ip_layer = packet["IP"]
            src_ip = str(ip_layer.src)
            dst_ip = str(ip_layer.dst)
            frag = getattr(ip_layer, "frag", 0) or 0
            if frag > 0:
                wrong_fragment = 1

        if packet.haslayer("TCP"):
            protocol = "tcp"
            tcp_layer = packet["TCP"]
            src_port = int(tcp_layer.sport)
            dst_port = int(tcp_layer.dport)
            tcp_flags = str(tcp_layer.flags)
            if "U" in tcp_flags or (getattr(tcp_layer, "urgptr", 0) or 0) > 0:
                urgent = 1
        elif packet.haslayer("UDP"):
            protocol = "udp"
            udp_layer = packet["UDP"]
            src_port = int(udp_layer.sport)
            dst_port = int(udp_layer.dport)
        elif packet.haslayer("ICMP"):
            protocol = "icmp"

    service = SERVICE_MAP.get(dst_port) or SERVICE_MAP.get(src_port) or (
        "private" if dst_port > 1024 else "other"
    )

    # Update or create bidirectional flow entry
    key, _ = _canonical_flow_key(src_ip, src_port, dst_ip, dst_port, protocol)
    if key in ACTIVE_FLOWS:
        flow = ACTIVE_FLOWS[key]
        ACTIVE_FLOWS.move_to_end(key)
        is_initiator = (src_ip == flow["init_src_ip"] and src_port == flow["init_src_port"])
        flow["last_seen"] = now
    else:
        is_initiator = True
        flow = {
            "init_src_ip": src_ip,
            "init_src_port": src_port,
            "init_dst_ip": dst_ip,
            "init_dst_port": dst_port,
            "start_time": now,
            "last_seen": now,
            "src_bytes": 0,
            "dst_bytes": 0,
            "flags_seen": set(),
            "rst_by_initiator": False,
            "rst_by_responder": False,
            "counted": False,
        }
        ACTIVE_FLOWS[key] = flow
        _prune_active_flows(now)

    if is_initiator:
        flow["src_bytes"] += pkt_len
    else:
        flow["dst_bytes"] += pkt_len

    for ch in tcp_flags:
        flow["flags_seen"].add(ch)
    if "R" in tcp_flags:
        if is_initiator:
            flow["rst_by_initiator"] = True
        else:
            flow["rst_by_responder"] = True

    flag = _derive_kdd_flag(flow, protocol)
    duration = max(0.0, round(now - flow["start_time"], 4))
    is_serror = 1.0 if flag in ("S0", "S1", "S2", "S3") else 0.0
    is_rerror = 1.0 if flag in ("REJ", "RSTO", "RSTR", "RSTOS0") else 0.0

    # Append connection record to bounded 2s rolling window
    FLOW_WINDOW.append((now, dst_ip, service, is_serror, is_rerror))

    # Compute genuine 2-second time-based statistics
    same_host = [rec for rec in FLOW_WINDOW if rec[1] == dst_ip]
    same_srv = [rec for rec in FLOW_WINDOW if rec[2] == service]

    count = len(same_host)
    srv_count = len(same_srv)

    if count > 0:
        serror_rate = sum(r[3] for r in same_host) / count
        rerror_rate = sum(r[4] for r in same_host) / count
        same_srv_on_host = sum(1 for r in same_host if r[2] == service)
        same_srv_rate = same_srv_on_host / count
        diff_srv_rate = 1.0 - same_srv_rate
    else:
        serror_rate = is_serror
        rerror_rate = is_rerror
        same_srv_rate = 1.0
        diff_srv_rate = 0.0

    if srv_count > 0:
        srv_serror_rate = sum(r[3] for r in same_srv) / srv_count
        srv_rerror_rate = sum(r[4] for r in same_srv) / srv_count
        diff_hosts_on_srv = sum(1 for r in same_srv if r[1] != dst_ip)
        srv_diff_host_rate = diff_hosts_on_srv / srv_count
    else:
        srv_serror_rate = is_serror
        srv_rerror_rate = is_rerror
        srv_diff_host_rate = 0.0

    # Update bounded per-destination-host history (last 100 entries)
    if dst_ip in DST_HOST_HISTORY:
        host_hist = DST_HOST_HISTORY[dst_ip]
        DST_HOST_HISTORY.move_to_end(dst_ip)
    else:
        if len(DST_HOST_HISTORY) >= MAX_DST_HOSTS:
            DST_HOST_HISTORY.popitem(last=False)
        host_hist = deque(maxlen=DST_HOST_HISTORY_LEN)
        DST_HOST_HISTORY[dst_ip] = host_hist

    # Store (service, src_port, is_serror, is_rerror, src_ip)
    host_hist.append((service, src_port, is_serror, is_rerror, src_ip))

    dst_host_count = len(host_hist)
    dst_host_same_srv = [h for h in host_hist if h[0] == service]
    dst_host_srv_count = len(dst_host_same_srv)

    dst_host_same_srv_rate = dst_host_srv_count / dst_host_count if dst_host_count else 1.0
    dst_host_diff_srv_rate = 1.0 - dst_host_same_srv_rate
    dst_host_same_src_port_rate = (
        sum(1 for h in host_hist if h[1] == src_port) / dst_host_count if dst_host_count else 0.0
    )
    dst_host_srv_diff_host_rate = (
        len({h[4] for h in dst_host_same_srv if h[4] != src_ip}) / dst_host_srv_count
        if dst_host_srv_count else 0.0
    )
    dst_host_serror_rate = (
        sum(h[2] for h in host_hist) / dst_host_count if dst_host_count else 0.0
    )
    dst_host_srv_serror_rate = (
        sum(h[2] for h in dst_host_same_srv) / dst_host_srv_count if dst_host_srv_count else 0.0
    )
    dst_host_rerror_rate = (
        sum(h[3] for h in host_hist) / dst_host_count if dst_host_count else 0.0
    )
    dst_host_srv_rerror_rate = (
        sum(h[3] for h in dst_host_same_srv) / dst_host_srv_count if dst_host_srv_count else 0.0
    )

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "duration": duration,
        "protocol_type": protocol,
        "service": service,
        "flag": flag,
        "src_bytes": int(flow["src_bytes"]),
        "dst_bytes": int(flow["dst_bytes"]),
        "land": 1 if (src_ip == dst_ip and src_port == dst_port and src_port > 0) else 0,
        "wrong_fragment": wrong_fragment,
        "urgent": urgent,
        # Content features cannot be extracted reliably from encrypted/header-only packets
        "hot": 0,
        "num_failed_logins": 0,
        "logged_in": 0,
        "num_compromised": 0,
        "root_shell": 0,
        "su_attempted": 0,
        "num_root": 0,
        "num_file_creations": 0,
        "num_shells": 0,
        "num_access_files": 0,
        "num_outbound_cmds": 0,
        "is_host_login": 0,
        "is_guest_login": 0,
        "count": int(count),
        "srv_count": int(srv_count),
        "serror_rate": round(serror_rate, 4),
        "srv_serror_rate": round(srv_serror_rate, 4),
        "rerror_rate": round(rerror_rate, 4),
        "srv_rerror_rate": round(srv_rerror_rate, 4),
        "same_srv_rate": round(same_srv_rate, 4),
        "diff_srv_rate": round(diff_srv_rate, 4),
        "srv_diff_host_rate": round(srv_diff_host_rate, 4),
        "dst_host_count": int(dst_host_count),
        "dst_host_srv_count": int(dst_host_srv_count),
        "dst_host_same_srv_rate": round(dst_host_same_srv_rate, 4),
        "dst_host_diff_srv_rate": round(dst_host_diff_srv_rate, 4),
        "dst_host_same_src_port_rate": round(dst_host_same_src_port_rate, 4),
        "dst_host_srv_diff_host_rate": round(dst_host_srv_diff_host_rate, 4),
        "dst_host_serror_rate": round(dst_host_serror_rate, 4),
        "dst_host_srv_serror_rate": round(dst_host_srv_serror_rate, 4),
        "dst_host_rerror_rate": round(dst_host_rerror_rate, 4),
        "dst_host_srv_rerror_rate": round(dst_host_srv_rerror_rate, 4),
    }
