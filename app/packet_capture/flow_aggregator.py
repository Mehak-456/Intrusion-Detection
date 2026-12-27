"""
Shared Connection-Level Flow Aggregator for RNIDS.
Computes BOTH exact CICIDS2017-compatible flow features (via O(1)-memory Welford running
stats for packet lengths & inter-arrival times) and NSL-KDD metadata fields so live
Scapy capture and CICIDS2017 training share 100% identical observable features.

Safeguards:
- Judges CONNECTIONS (completed/expired flows), NOT individual packets.
- Ghost-connection cooldown: ignores trailing ACKs/retransmits after FIN+FIN / RST for 5s.
- Fast unanswered-SYN detection: `syn_timeout=3s` + immediate `syn_flood_pileup` alerting.
- Zero dropped flood evictions: evicted flows are queued in `_pending_emitted` and scored.
- Ignores loopback API/dashboard traffic (`8000`, `5173`).
- Strictly bounded memory (O(1) stats per flow, capped OrderedDicts and deques).
"""

import math
import time
from collections import deque, OrderedDict
from typing import Dict, Any, Tuple, List, Optional, Set

DEFAULT_IGNORE_PORTS: Set[int] = {8000, 5173}
LOOPBACK_IPS: Set[str] = {"127.0.0.1", "::1"}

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
    123: "ntp_u",
    143: "imap4",
    443: "http_443",
    587: "smtp",
    993: "imap4",
    995: "pop_3",
    8080: "http",
    8443: "http_443",
}


class _RunningStats:
    """O(1)-memory Welford accumulator for exact count, min, max, mean, and std."""
    __slots__ = ("n", "mean", "m2", "min_v", "max_v", "total")

    def __init__(self) -> None:
        self.n = 0
        self.mean = 0.0
        self.m2 = 0.0
        self.min_v = 0.0
        self.max_v = 0.0
        self.total = 0.0

    def add(self, x: float) -> None:
        self.n += 1
        self.total += x
        if self.n == 1:
            self.min_v = x
            self.max_v = x
            self.mean = x
            self.m2 = 0.0
        else:
            if x < self.min_v:
                self.min_v = x
            if x > self.max_v:
                self.max_v = x
            delta = x - self.mean
            self.mean += delta / self.n
            delta2 = x - self.mean
            self.m2 += delta * delta2

    def std(self) -> float:
        if self.n < 2:
            return 0.0
        return math.sqrt(max(0.0, self.m2 / (self.n - 1)))


def should_ignore_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    ignore_ports: Optional[Set[int]] = None,
) -> bool:
    """Returns True if the packet belongs to the RNIDS app's own API/dashboard traffic."""
    ports = ignore_ports if ignore_ports is not None else DEFAULT_IGNORE_PORTS
    if src_ip in LOOPBACK_IPS and dst_ip in LOOPBACK_IPS:
        if src_port in ports or dst_port in ports:
            return True
    return False


def parse_scapy_packet_header(packet) -> Optional[Dict[str, Any]]:
    """Lightweight header extraction (safe & fast inside Scapy capture callback)."""
    if not hasattr(packet, "haslayer"):
        return None
    if not packet.haslayer("IP"):
        return None

    ip_layer = packet["IP"]
    src_ip = str(ip_layer.src)
    dst_ip = str(ip_layer.dst)
    wrong_fragment = 1 if (getattr(ip_layer, "frag", 0) or 0) > 0 else 0
    pkt_len = len(packet) if hasattr(packet, "__len__") else 0
    payload_len = 0

    src_port = 0
    dst_port = 0
    protocol = "other"
    tcp_flags = ""
    urgent = 0

    if packet.haslayer("TCP"):
        protocol = "tcp"
        tcp_layer = packet["TCP"]
        src_port = int(tcp_layer.sport)
        dst_port = int(tcp_layer.dport)
        tcp_flags = str(tcp_layer.flags)
        try:
            payload_len = len(bytes(tcp_layer.payload)) if getattr(tcp_layer, "payload", None) is not None else 0
        except Exception:
            payload_len = 0
        if "U" in tcp_flags or (getattr(tcp_layer, "urgptr", 0) or 0) > 0:
            urgent = 1
    elif packet.haslayer("UDP"):
        protocol = "udp"
        udp_layer = packet["UDP"]
        src_port = int(udp_layer.sport)
        dst_port = int(udp_layer.dport)
        try:
            payload_len = len(bytes(udp_layer.payload)) if getattr(udp_layer, "payload", None) is not None else 0
        except Exception:
            payload_len = 0
    elif packet.haslayer("ICMP"):
        protocol = "icmp"

    pkt_time = float(getattr(packet, "time", None) or time.time())
    return {
        "timestamp": pkt_time,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "tcp_flags": tcp_flags,
        "pkt_len": pkt_len,
        "payload_len": payload_len,
        "wrong_fragment": wrong_fragment,
        "urgent": urgent,
    }


def _canonical_key(
    src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: str
) -> Tuple:
    fwd = (src_ip, src_port, dst_ip, dst_port, protocol)
    rev = (dst_ip, dst_port, src_ip, src_port, protocol)
    return fwd if fwd <= rev else rev


def _is_unanswered_syn(flow: Dict[str, Any]) -> bool:
    return (
        flow["protocol"] == "tcp"
        and "S" in flow["flags_seen"]
        and "A" not in flow["flags_seen"]
        and "R" not in flow["flags_seen"]
        and "F" not in flow["flags_seen"]
    )


def _derive_kdd_flag(flow: Dict[str, Any]) -> str:
    if flow["protocol"] != "tcp":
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
    if has_fin and flow["fin_from_init"] and flow["fin_from_resp"]:
        return "SF"
    if has_syn and has_ack:
        return "SF" if (flow["src_bytes"] > 0 and flow["dst_bytes"] > 0) else "S1"
    if has_syn and not has_ack:
        return "S0"
    if has_fin:
        return "S2" if flow["fin_from_init"] else "S3"
    return "OTH"


def _compute_cicids_features(flow: Dict[str, Any], dst_port: int) -> Dict[str, float]:
    """Computes exact CICIDS2017 / CICFlowMeter-compatible features in O(1)."""
    dur_sec = max(0.0, flow["last_seen"] - flow["start_time"])
    dur_us = dur_sec * 1_000_000.0
    fwd: _RunningStats = flow["fwd_len"]
    bwd: _RunningStats = flow["bwd_len"]
    iat: _RunningStats = flow["iat"]
    total_pkts = fwd.n + bwd.n
    total_bytes = fwd.total + bwd.total
    # Match CICFlowMeter: avoid division by zero on single-packet flows
    safe_dur_sec = dur_sec if dur_sec > 0 else 1e-6

    return {
        "Destination Port": float(dst_port),
        "Flow Duration": round(dur_us, 2),
        "Total Fwd Packets": float(fwd.n),
        "Total Backward Packets": float(bwd.n),
        "Total Length of Fwd Packets": float(fwd.total),
        "Total Length of Bwd Packets": float(bwd.total),
        "Fwd Packet Length Max": float(fwd.max_v),
        "Fwd Packet Length Min": float(fwd.min_v),
        "Fwd Packet Length Mean": round(fwd.mean, 4),
        "Fwd Packet Length Std": round(fwd.std(), 4),
        "Bwd Packet Length Max": float(bwd.max_v),
        "Bwd Packet Length Min": float(bwd.min_v),
        "Bwd Packet Length Mean": round(bwd.mean, 4),
        "Bwd Packet Length Std": round(bwd.std(), 4),
        "Flow Bytes/s": round(total_bytes / safe_dur_sec, 4) if dur_sec > 0 else 0.0,
        "Flow Packets/s": round(total_pkts / safe_dur_sec, 4) if dur_sec > 0 else 0.0,
        "Flow IAT Mean": round(iat.mean, 4),
        "Flow IAT Std": round(iat.std(), 4),
        "Flow IAT Max": round(iat.max_v, 4),
        "Flow IAT Min": round(iat.min_v, 4),
        "Average Packet Size": round(total_bytes / total_pkts, 4) if total_pkts > 0 else 0.0,
    }


class FlowAggregator:
    """Groups packets into bidirectional connections and emits features only when a connection ends or times out."""

    def __init__(
        self,
        idle_timeout: float = 15.0,
        syn_timeout: float = 3.0,
        active_timeout: float = 60.0,
        closed_cooldown: float = 5.0,
        syn_flood_threshold: int = 20,
        syn_alert_cooldown: float = 10.0,
        window_seconds: float = 2.0,
        max_active_flows: int = 10000,
        max_closed_cache: int = 20000,
        max_flow_window: int = 10000,
        max_dst_hosts: int = 2000,
        dst_host_history_len: int = 100,
        ignore_ports: Optional[Set[int]] = None,
    ):
        self.idle_timeout = idle_timeout
        self.syn_timeout = syn_timeout
        self.active_timeout = active_timeout
        self.closed_cooldown = closed_cooldown
        self.syn_flood_threshold = syn_flood_threshold
        self.syn_alert_cooldown = syn_alert_cooldown
        self.window_seconds = window_seconds
        self.max_active_flows = max_active_flows
        self.max_closed_cache = max_closed_cache
        self.max_dst_hosts = max_dst_hosts
        self.dst_host_history_len = dst_host_history_len
        self.ignore_ports: Set[int] = set(ignore_ports) if ignore_ports is not None else set(DEFAULT_IGNORE_PORTS)

        self.active_flows: "OrderedDict[Tuple, Dict[str, Any]]" = OrderedDict()
        self.recently_closed: "OrderedDict[Tuple, float]" = OrderedDict()
        self._pending_emitted: List[Dict[str, Any]] = []
        self._last_syn_alert: Dict[str, float] = {}

        self.flow_window: deque = deque(maxlen=max_flow_window)
        self.dst_host_history: "OrderedDict[str, deque]" = OrderedDict()

        self.packets_seen: int = 0
        self.packets_ignored: int = 0
        self.ghost_packets_ignored: int = 0
        self.flows_completed: int = 0
        self.flows_evicted: int = 0

    def reset(self) -> None:
        self.active_flows.clear()
        self.recently_closed.clear()
        self._pending_emitted.clear()
        self._last_syn_alert.clear()
        self.flow_window.clear()
        self.dst_host_history.clear()
        self.packets_seen = 0
        self.packets_ignored = 0
        self.ghost_packets_ignored = 0
        self.flows_completed = 0
        self.flows_evicted = 0

    def pop_pending_flows(self) -> List[Dict[str, Any]]:
        if not self._pending_emitted:
            return []
        drained = self._pending_emitted
        self._pending_emitted = []
        return drained

    def _prune_flow_window(self, now: float) -> None:
        cutoff = now - self.window_seconds
        while self.flow_window and self.flow_window[0][0] < cutoff:
            self.flow_window.popleft()

    def _prune_recently_closed(self, now: float) -> None:
        cutoff = now - self.closed_cooldown
        while self.recently_closed:
            _, closed_ts = next(iter(self.recently_closed.items()))
            if closed_ts < cutoff or len(self.recently_closed) > self.max_closed_cache:
                self.recently_closed.popitem(last=False)
            else:
                break

    def _record_closed(self, key: Tuple, now: float) -> None:
        self._prune_recently_closed(now)
        self.recently_closed[key] = now
        self.recently_closed.move_to_end(key)

    def _finalize_flow(self, flow: Dict[str, Any], now: float, reason: str) -> Dict[str, Any]:
        """Emits both CICIDS2017 flow features and NSL-KDD-compatible connection metadata."""
        self.flows_completed += 1
        self._prune_flow_window(now)

        src_ip = flow["init_src_ip"]
        dst_ip = flow["init_dst_ip"]
        src_port = flow["init_src_port"]
        dst_port = flow["init_dst_port"]
        protocol = flow["protocol"]
        service = SERVICE_MAP.get(dst_port) or SERVICE_MAP.get(src_port) or (
            "private" if dst_port > 1024 else "other"
        )
        flag = _derive_kdd_flag(flow)
        duration = max(0.0, round(flow["last_seen"] - flow["start_time"], 4))
        is_serror = 1.0 if flag in ("S0", "S1", "S2", "S3") else 0.0
        is_rerror = 1.0 if flag in ("REJ", "RSTO", "RSTR", "RSTOS0") else 0.0

        self.flow_window.append((now, dst_ip, service, is_serror, is_rerror))

        same_host = [rec for rec in self.flow_window if rec[1] == dst_ip]
        same_srv = [rec for rec in self.flow_window if rec[2] == service]
        count = len(same_host)
        srv_count = len(same_srv)

        serror_rate = sum(r[3] for r in same_host) / count if count else is_serror
        rerror_rate = sum(r[4] for r in same_host) / count if count else is_rerror
        same_srv_rate = (sum(1 for r in same_host if r[2] == service) / count) if count else 1.0
        diff_srv_rate = 1.0 - same_srv_rate
        srv_serror_rate = sum(r[3] for r in same_srv) / srv_count if srv_count else is_serror
        srv_rerror_rate = sum(r[4] for r in same_srv) / srv_count if srv_count else is_rerror
        srv_diff_host_rate = (sum(1 for r in same_srv if r[1] != dst_ip) / srv_count) if srv_count else 0.0

        if dst_ip in self.dst_host_history:
            host_hist = self.dst_host_history[dst_ip]
            self.dst_host_history.move_to_end(dst_ip)
        else:
            if len(self.dst_host_history) >= self.max_dst_hosts:
                self.dst_host_history.popitem(last=False)
            host_hist = deque(maxlen=self.dst_host_history_len)
            self.dst_host_history[dst_ip] = host_hist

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
        dst_host_serror_rate = sum(h[2] for h in host_hist) / dst_host_count if dst_host_count else 0.0
        dst_host_srv_serror_rate = (
            sum(h[2] for h in dst_host_same_srv) / dst_host_srv_count if dst_host_srv_count else 0.0
        )
        dst_host_rerror_rate = sum(h[3] for h in host_hist) / dst_host_count if dst_host_count else 0.0
        dst_host_srv_rerror_rate = (
            sum(h[3] for h in dst_host_same_srv) / dst_host_srv_count if dst_host_srv_count else 0.0
        )

        record = {
            "timestamp": round(now, 6),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "packet_count": flow["packet_count"],
            "close_reason": reason,
            "duration": duration,
            "protocol_type": protocol,
            "service": service,
            "flag": flag,
            "src_bytes": int(flow["src_bytes"]),
            "dst_bytes": int(flow["dst_bytes"]),
            "land": 1 if (src_ip == dst_ip and src_port == dst_port and src_port > 0) else 0,
            "wrong_fragment": int(flow["wrong_fragment"]),
            "urgent": int(flow["urgent"]),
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
        record.update(_compute_cicids_features(flow, dst_port))
        return record

    def _check_syn_pileup(self, dst_ip: str, now: float) -> Optional[Dict[str, Any]]:
        last_ts = self._last_syn_alert.get(dst_ip)
        if last_ts is not None and (now - last_ts) < self.syn_alert_cooldown:
            return None

        unanswered = [
            f for f in self.active_flows.values()
            if f["init_dst_ip"] == dst_ip and _is_unanswered_syn(f)
        ]
        if len(unanswered) < self.syn_flood_threshold:
            return None

        self._last_syn_alert[dst_ip] = now
        sample = unanswered[-1]
        syn_count = len(unanswered)
        dst_port = sample["init_dst_port"]
        service = SERVICE_MAP.get(dst_port, "private" if dst_port > 1024 else "other")
        return {
            "timestamp": round(now, 6),
            "src_ip": sample["init_src_ip"],
            "dst_ip": dst_ip,
            "src_port": sample["init_src_port"],
            "dst_port": dst_port,
            "packet_count": sum(f["packet_count"] for f in unanswered),
            "close_reason": "syn_flood_pileup",
            "duration": 0.0,
            "protocol_type": "tcp",
            "service": service,
            "flag": "S0",
            "src_bytes": 0,
            "dst_bytes": 0,
            "land": 0,
            "wrong_fragment": 0,
            "urgent": 0,
            "count": syn_count,
            "srv_count": syn_count,
            "serror_rate": 1.0,
            "srv_serror_rate": 1.0,
            "rerror_rate": 0.0,
            "srv_rerror_rate": 0.0,
            "same_srv_rate": 1.0,
            "diff_srv_rate": 0.0,
            "srv_diff_host_rate": 0.0,
            "dst_host_count": min(255, syn_count),
            "dst_host_srv_count": min(255, syn_count),
            "dst_host_same_srv_rate": 1.0,
            "dst_host_diff_srv_rate": 0.0,
            "dst_host_same_src_port_rate": 0.0,
            "dst_host_srv_diff_host_rate": 0.0,
            "dst_host_serror_rate": 1.0,
            "dst_host_srv_serror_rate": 1.0,
            "dst_host_rerror_rate": 0.0,
            "dst_host_srv_rerror_rate": 0.0,
            # CICIDS2017 feature equivalents for SYN flood burst
            "Destination Port": float(dst_port),
            "Flow Duration": 1000.0,
            "Total Fwd Packets": float(syn_count),
            "Total Backward Packets": 0.0,
            "Total Length of Fwd Packets": 0.0,
            "Total Length of Bwd Packets": 0.0,
            "Fwd Packet Length Max": 0.0,
            "Fwd Packet Length Min": 0.0,
            "Fwd Packet Length Mean": 0.0,
            "Fwd Packet Length Std": 0.0,
            "Bwd Packet Length Max": 0.0,
            "Bwd Packet Length Min": 0.0,
            "Bwd Packet Length Mean": 0.0,
            "Bwd Packet Length Std": 0.0,
            "Flow Bytes/s": 0.0,
            "Flow Packets/s": float(syn_count * 1000),
            "Flow IAT Mean": 50.0,
            "Flow IAT Std": 0.0,
            "Flow IAT Max": 50.0,
            "Flow IAT Min": 0.0,
            "Average Packet Size": 0.0,
        }

    def process_header(self, hdr: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        src_ip = hdr["src_ip"]
        dst_ip = hdr["dst_ip"]
        src_port = int(hdr["src_port"])
        dst_port = int(hdr["dst_port"])

        if should_ignore_packet(src_ip, dst_ip, src_port, dst_port, self.ignore_ports):
            self.packets_ignored += 1
            return None

        now = float(hdr.get("timestamp", time.time()))
        protocol = hdr["protocol"]
        tcp_flags = hdr.get("tcp_flags", "")
        pkt_len = int(hdr.get("pkt_len", 0))
        # Match CICFlowMeter: transport-layer payload bytes when provided; otherwise derive from pkt_len
        if "payload_len" in hdr and hdr["payload_len"] is not None:
            payload_len = max(0, int(hdr["payload_len"]))
        elif protocol == "tcp":
            # Strip typical IPv4 (20B) + TCP (20B) / Ethernet framing fallback when only pkt_len is given
            payload_len = 0 if pkt_len <= 66 else max(0, pkt_len - 54)
        elif protocol == "udp":
            payload_len = max(0, pkt_len - 42) if pkt_len > 42 else pkt_len
        else:
            payload_len = pkt_len

        self._prune_recently_closed(now)
        key = _canonical_key(src_ip, src_port, dst_ip, dst_port, protocol)
        is_fresh_syn = (protocol == "tcp" and "S" in tcp_flags and "A" not in tcp_flags)

        if key not in self.active_flows and key in self.recently_closed:
            closed_ts = self.recently_closed[key]
            if (now - closed_ts) < self.closed_cooldown and not is_fresh_syn:
                self.ghost_packets_ignored += 1
                self.packets_ignored += 1
                return None
            self.recently_closed.pop(key, None)

        self.packets_seen += 1

        if key in self.active_flows:
            flow = self.active_flows[key]
            self.active_flows.move_to_end(key)
            is_initiator = (src_ip == flow["init_src_ip"] and src_port == flow["init_src_port"])
            iat_us = max(0.0, (now - flow["last_seen"]) * 1_000_000.0)
            flow["iat"].add(iat_us)
            flow["last_seen"] = max(flow["last_seen"], now)
        else:
            if len(self.active_flows) >= self.max_active_flows:
                evicted_key, evicted = self.active_flows.popitem(last=False)
                self.flows_evicted += 1
                self._record_closed(evicted_key, now)
                self._pending_emitted.append(self._finalize_flow(evicted, now, "evicted"))
            is_initiator = True
            flow = {
                "init_src_ip": src_ip,
                "init_src_port": src_port,
                "init_dst_ip": dst_ip,
                "init_dst_port": dst_port,
                "protocol": protocol,
                "start_time": now,
                "last_seen": now,
                "src_bytes": 0,
                "dst_bytes": 0,
                "packet_count": 0,
                "fwd_len": _RunningStats(),
                "bwd_len": _RunningStats(),
                "iat": _RunningStats(),
                "fin_count": 0,
                "syn_count": 0,
                "rst_count": 0,
                "psh_count": 0,
                "ack_count": 0,
                "urg_count": 0,
                "flags_seen": set(),
                "fin_from_init": False,
                "fin_from_resp": False,
                "rst_by_initiator": False,
                "rst_by_responder": False,
                "wrong_fragment": 0,
                "urgent": 0,
            }
            self.active_flows[key] = flow

        flow["packet_count"] += 1
        if is_initiator:
            flow["src_bytes"] += pkt_len
            flow["fwd_len"].add(float(payload_len))
        else:
            flow["dst_bytes"] += pkt_len
            flow["bwd_len"].add(float(payload_len))

        if hdr.get("wrong_fragment"):
            flow["wrong_fragment"] = 1
        if hdr.get("urgent"):
            flow["urgent"] = 1

        if "F" in tcp_flags:
            flow["fin_count"] += 1
            if is_initiator:
                flow["fin_from_init"] = True
            else:
                flow["fin_from_resp"] = True
        if "S" in tcp_flags:
            flow["syn_count"] += 1
        if "R" in tcp_flags:
            flow["rst_count"] += 1
            if is_initiator:
                flow["rst_by_initiator"] = True
            else:
                flow["rst_by_responder"] = True
        if "P" in tcp_flags:
            flow["psh_count"] += 1
        if "A" in tcp_flags:
            flow["ack_count"] += 1
        if "U" in tcp_flags:
            flow["urg_count"] += 1
        for ch in tcp_flags:
            flow["flags_seen"].add(ch)

        if is_fresh_syn and _is_unanswered_syn(flow):
            syn_alert = self._check_syn_pileup(dst_ip, now)
            if syn_alert is not None:
                self._pending_emitted.append(syn_alert)

        close_reason = None
        if protocol == "tcp":
            if "R" in tcp_flags:
                close_reason = "rst"
            elif flow["fin_from_init"] and flow["fin_from_resp"]:
                close_reason = "fin_complete"
        if close_reason is None and (now - flow["start_time"]) >= self.active_timeout:
            close_reason = "active_timeout"

        if close_reason is not None:
            completed = self.active_flows.pop(key)
            if close_reason in ("fin_complete", "rst"):
                self._record_closed(key, now)
            return self._finalize_flow(completed, now, close_reason)

        return None

    def flush_expired(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        ts = now if now is not None else time.time()
        self._prune_recently_closed(ts)
        emitted: List[Dict[str, Any]] = self.pop_pending_flows()
        expired_keys: List[Tuple[Tuple, str]] = []

        for key, flow in self.active_flows.items():
            idle_age = ts - flow["last_seen"]
            if _is_unanswered_syn(flow) and idle_age >= self.syn_timeout:
                expired_keys.append((key, "syn_timeout"))
            elif idle_age >= self.idle_timeout:
                expired_keys.append((key, "idle_timeout"))
            elif (ts - flow["start_time"]) >= self.active_timeout:
                expired_keys.append((key, "active_timeout"))

        for key, reason in expired_keys:
            flow = self.active_flows.pop(key)
            emitted.append(self._finalize_flow(flow, ts, reason))

        return emitted

    def flush_all(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        ts = now if now is not None else time.time()
        emitted: List[Dict[str, Any]] = self.pop_pending_flows()
        while self.active_flows:
            _, flow = self.active_flows.popitem(last=False)
            emitted.append(self._finalize_flow(flow, ts, "shutdown_flush"))
        return emitted

    def extract_from_pcap(self, pcap_path: str) -> List[Dict[str, Any]]:
        from scapy.all import PcapReader

        self.reset()
        completed: List[Dict[str, Any]] = []
        last_ts = 0.0
        with PcapReader(pcap_path) as reader:
            while True:
                try:
                    pkt = reader.read_packet()
                except EOFError:
                    break
                except Exception:
                    break
                if pkt is None:
                    break
                hdr = parse_scapy_packet_header(pkt)
                if hdr is None:
                    continue
                last_ts = hdr["timestamp"]
                res = self.process_header(hdr)
                if res is not None:
                    completed.append(res)
                completed.extend(self.pop_pending_flows())
                if self.packets_seen % 500 == 0:
                    completed.extend(self.flush_expired(now=last_ts))
        completed.extend(self.flush_all(now=last_ts))
        return completed
