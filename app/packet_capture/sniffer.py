"""
Live Packet Sniffer Thread for RNIDS using Scapy.
Captures live network interface packets, converts them into feature vectors, and feeds them into the hybrid ML pipeline.
"""

import threading
import time
from typing import Optional
from app.packet_capture.feature_extractor import extract_features_from_scapy_packet
from app.ml.pipeline import pipeline
from app.database.connection import SessionLocal
from app.services.alert_engine import process_prediction_and_alert
from app.utils.logger import logger

# Try importing Scapy
HAS_SCAPY = False
try:
    from scapy.all import sniff
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False


class LivePacketSniffer:
    def __init__(self, interface: Optional[str] = None):
        self.interface = interface
        self.is_running = False
        self._thread: Optional[threading.Thread] = None

    def start(self) -> bool:
        """Starts background packet sniffer thread."""
        if not HAS_SCAPY:
            logger.error("[Sniffer] Scapy library is not installed or available.")
            return False
            
        if self.is_running:
            return True

        self.is_running = True
        self._thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self._thread.start()
        logger.info(f"[Sniffer] Live packet sniffer started on interface '{self.interface or 'default'}'.")
        return True

    def stop(self) -> bool:
        """Stops background packet sniffer thread."""
        self.is_running = False
        logger.info("[Sniffer] Stopping live packet sniffer...")
        return True

    def _sniff_loop(self) -> None:
        """Internal sniffing loop executing Scapy sniff callback."""
        try:
            sniff(
                iface=self.interface,
                prn=self._packet_callback,
                stop_filter=lambda p: not self.is_running,
                store=False
            )
        except Exception as e:
            logger.error(f"[Sniffer] Scapy sniffer encountered error (Permission or Driver missing): {e}")
            self.is_running = False

    def _packet_callback(self, packet) -> None:
        """Callback invoked for each captured network packet."""
        try:
            raw_features = extract_features_from_scapy_packet(packet)
            inference_result = pipeline.predict_packet(raw_features)
            
            db = SessionLocal()
            try:
                process_prediction_and_alert(db, raw_features, inference_result)
            finally:
                db.close()
        except Exception as e:
            logger.error(f"[Sniffer] Error processing live packet: {e}")


live_sniffer = LivePacketSniffer()
