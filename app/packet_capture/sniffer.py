"""
High-Throughput Live Packet Sniffer for RNIDS using Scapy.

Architecture (Producer -> Bounded Queue -> Flow Aggregator -> Micro-Batch ML Worker):
1. Scapy capture callback ONLY filters self-traffic, parses lightweight headers, and pushes
   to a bounded queue (`put_nowait`) — zero ML or DB latency on the capture thread.
2. Worker thread aggregates packets into bidirectional connections via `FlowAggregator`,
   emits completed/expired flows (FIN+FIN, RST, idle timeout, active timeout), and runs
   vectorized batched ML inference (`pipeline.predict_batch`) + single DB batch commit.
"""

import os
import queue
import threading
import time
from typing import Optional, List, Dict, Any
from app.packet_capture.flow_aggregator import (
    FlowAggregator,
    parse_scapy_packet_header,
    should_ignore_packet,
)
from app.ml.pipeline import pipeline
from app.database.connection import SessionLocal
from app.services.alert_engine import process_batch_predictions_and_alerts
from app.utils.logger import logger

HAS_SCAPY = False
try:
    from scapy.all import sniff
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False


class LivePacketSniffer:
    def __init__(
        self,
        interface: Optional[str] = None,
        batch_size: int = 32,
        batch_timeout: float = 0.25,
        queue_maxsize: int = 20000,
        idle_timeout: float = 15.0,
        active_timeout: float = 60.0,
        ignore_ports: Optional[set] = None,
    ):
        self.interface = interface
        self.batch_size = batch_size
        self.batch_timeout = batch_timeout
        self.ignore_ports = set(ignore_ports) if ignore_ports is not None else {8000, 5173}

        self.aggregator = FlowAggregator(
            idle_timeout=idle_timeout,
            active_timeout=active_timeout,
            ignore_ports=self.ignore_ports,
        )
        self._pkt_queue: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=queue_maxsize)
        self.is_running: bool = False
        self._sniff_thread: Optional[threading.Thread] = None
        self._worker_thread: Optional[threading.Thread] = None
        self._startup_event = threading.Event()
        self.last_error: Optional[str] = None

        # Operational telemetry
        self.packets_dropped: int = 0
        self.packets_enqueued: int = 0
        self.flows_scored: int = 0

    def _build_bpf_filter(self) -> Optional[str]:
        """Builds a BPF filter ignoring loopback traffic to RNIDS's own API/dashboard ports."""
        if not self.ignore_ports:
            return None
        port_expr = " or ".join(f"port {int(p)}" for p in sorted(self.ignore_ports))
        return f"not (host 127.0.0.1 and ({port_expr}))"

    def start(self, startup_timeout: float = 0.6) -> bool:
        """Starts Scapy producer and verifies the sniffer thread stays alive without error.

        Returns False (and sets `self.last_error`) if libpcap/Npcap is missing, permissions fail,
        or the sniffer thread exits during startup.
        """
        if not HAS_SCAPY:
            self.last_error = "Scapy library is not installed or available."
            logger.error(f"[Sniffer] {self.last_error}")
            return False
        if self.is_running:
            return True

        self.aggregator.reset()
        self.packets_dropped = 0
        self.packets_enqueued = 0
        self.flows_scored = 0
        self.last_error = None
        self._startup_event = threading.Event()
        self.is_running = True

        self._sniff_thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self._sniff_thread.start()

        # Wait briefly for any immediate libpcap / permission / driver failure
        self._startup_event.wait(timeout=startup_timeout)

        if self.last_error is not None or not self.is_running or not self._sniff_thread.is_alive():
            if self.last_error is None:
                self.last_error = "Sniffer thread exited immediately after starting (check libpcap / Npcap / permissions)."
            self.is_running = False
            logger.error(f"[Sniffer] {self.last_error}")
            return False

        self._worker_thread = threading.Thread(target=self._worker_loop, daemon=True)
        self._worker_thread.start()

        logger.info(
            f"[Sniffer] Started connection-level queued sniffer on '{self.interface or 'default'}' "
            f"(batch_size={self.batch_size}, ignore_ports={sorted(self.ignore_ports)})."
        )
        return True

    def stop(self) -> bool:
        """Stops capture loop cleanly (worker drains remaining queued packets & flushes flows)."""
        self.is_running = False
        logger.info("[Sniffer] Stopping live packet sniffer...")
        return True

    def _sniff_loop(self) -> None:
        """Producer loop executing Scapy sniff with optional BPF self-traffic exclusion."""
        bpf = self._build_bpf_filter()
        try:
            sniff(
                iface=self.interface,
                filter=bpf,
                prn=self._packet_callback,
                stop_filter=lambda p: not self.is_running,
                store=False,
            )
            if self.is_running:
                self.last_error = "Scapy sniff returned unexpectedly without active capture."
                self.is_running = False
        except Exception as e:
            self.last_error = f"Scapy sniffer failed to start: {e}"
            logger.error(f"[Sniffer] {self.last_error}")
            self.is_running = False
        finally:
            self._startup_event.set()

    def _packet_callback(self, packet) -> None:
        """Fast non-blocking producer callback: ignores self-traffic and enqueues header only."""
        hdr = parse_scapy_packet_header(packet)
        if hdr is None:
            return
        if should_ignore_packet(hdr["src_ip"], hdr["dst_ip"], hdr["src_port"], hdr["dst_port"], self.ignore_ports):
            self.aggregator.packets_ignored += 1
            return
        try:
            self._pkt_queue.put_nowait(hdr)
            self.packets_enqueued += 1
        except queue.Full:
            self.packets_dropped += 1

    def _score_and_persist_batch(self, flows: List[Dict[str, Any]]) -> None:
        """Runs ONE vectorized ML batch call and ONE DB commit for all flows in the batch."""
        if not flows:
            return
        try:
            if not pipeline.is_ready:
                pipeline.load_pipeline()
            if not pipeline.is_ready:
                return
            results = pipeline.predict_batch(flows)
            db = SessionLocal()
            try:
                process_batch_predictions_and_alerts(db, flows, results)
            finally:
                db.close()
            self.flows_scored += len(flows)
        except Exception as e:
            logger.error(f"[Sniffer Worker] Batch prediction/persist error: {e}")

    def _worker_loop(self) -> None:
        """Consumer loop: aggregates packets into flows, flushes timeouts, scores in micro-batches."""
        pending_flows: List[Dict[str, Any]] = []
        last_batch_flush = time.time()
        last_idle_check = time.time()

        while self.is_running or not self._pkt_queue.empty():
            try:
                hdr = self._pkt_queue.get(timeout=0.1)
                completed = self.aggregator.process_header(hdr)
                if completed is not None:
                    pending_flows.append(completed)
                # Immediately collect any evicted flows or SYN-pileup alerts (never drop!)
                pending_flows.extend(self.aggregator.pop_pending_flows())
            except queue.Empty:
                pass

            now = time.time()
            # Periodically emit idle/active timed-out connections
            if (now - last_idle_check) >= 0.5:
                pending_flows.extend(self.aggregator.flush_expired(now=now))
                last_idle_check = now

            # Flush micro-batch when full or batch_timeout reached
            if pending_flows and (
                len(pending_flows) >= self.batch_size
                or (now - last_batch_flush) >= self.batch_timeout
            ):
                batch = pending_flows[: self.batch_size]
                pending_flows = pending_flows[self.batch_size :]
                self._score_and_persist_batch(batch)
                last_batch_flush = now

        # Drain remaining active connections on stop
        pending_flows.extend(self.aggregator.flush_all())
        while pending_flows:
            batch = pending_flows[: self.batch_size]
            pending_flows = pending_flows[self.batch_size :]
            self._score_and_persist_batch(batch)

    def get_stats(self) -> Dict[str, Any]:
        return {
            "packets_enqueued": self.packets_enqueued,
            "packets_dropped": self.packets_dropped,
            "packets_ignored": self.aggregator.packets_ignored,
            "ghost_packets_ignored": self.aggregator.ghost_packets_ignored,
            "flows_evicted": self.aggregator.flows_evicted,
            "queue_depth": self._pkt_queue.qsize(),
            "active_flows": len(self.aggregator.active_flows),
            "flows_completed": self.aggregator.flows_completed,
            "flows_scored": self.flows_scored,
        }


live_sniffer = LivePacketSniffer(interface=os.getenv("CAPTURE_INTERFACE") or None)
