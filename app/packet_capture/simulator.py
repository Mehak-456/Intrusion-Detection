"""
Real-Time Network Traffic Simulator for RNIDS.
Generates realistic normal web flows and attack patterns (DoS, Port Scans, Brute Force, Zero-Day anomalies)
for zero-permission, 100% demoable operation on any OS.
"""

import time
import random
import threading
from typing import Optional, Dict, Any
from app.ml.pipeline import pipeline
from app.database.connection import SessionLocal
from app.services.alert_engine import process_prediction_and_alert
from app.utils.logger import logger

ATTACK_SIMULATION_PROFILES = [
    # 60% Normal Traffic
    {"type": "normal", "weight": 60, "src_ip": "192.168.1.", "dst_ip": "10.0.0.15", "port": 443, "proto": "tcp", "service": "http", "flag": "SF"},
    {"type": "normal", "weight": 60, "src_ip": "192.168.1.", "dst_ip": "8.8.8.8", "port": 53, "proto": "udp", "service": "domain_u", "flag": "SF"},
    
    # 15% DoS Attack (Neptune / SYN Flood)
    {"type": "dos", "weight": 15, "src_ip": "172.16.0.", "dst_ip": "10.0.0.10", "port": 80, "proto": "tcp", "service": "private", "flag": "S0"},
    
    # 10% Probe (Port Scan / Satan)
    {"type": "probe", "weight": 10, "src_ip": "45.33.32.", "dst_ip": "10.0.0.1", "port": 22, "proto": "tcp", "service": "private", "flag": "REJ"},
    
    # 8% R2L (SSH Brute Force / Password Guessing)
    {"type": "r2l", "weight": 8, "src_ip": "198.51.100.", "dst_ip": "10.0.0.5", "port": 22, "proto": "tcp", "service": "telnet", "flag": "SF"},
    
    # 4% U2R (Buffer Overflow / Privilege Escalation)
    {"type": "u2r", "weight": 4, "src_ip": "10.0.0.100", "dst_ip": "10.0.0.1", "port": 21, "proto": "tcp", "service": "ftp", "flag": "SF"},

    # 3% Zero-Day Anomaly (Novel Pattern)
    {"type": "zero_day", "weight": 3, "src_ip": "203.0.113.", "dst_ip": "10.0.0.99", "port": 9999, "proto": "tcp", "service": "other", "flag": "OTH"}
]


class PacketSimulator:
    def __init__(self):
        self.is_running: bool = False
        self._thread: Optional[threading.Thread] = None
        self.packet_count: int = 0
        self.interval: float = 1.5

    def start(self, interval: float = 1.5) -> bool:
        """Starts background simulation thread."""
        if self.is_running:
            return True
            
        self.interval = interval
        self.is_running = True
        self._thread = threading.Thread(target=self._simulation_loop, daemon=True)
        self._thread.start()
        logger.info(f"[Simulator] Traffic simulator started (Interval: {self.interval}s).")
        return True

    def stop(self) -> bool:
        """Stops background simulation thread."""
        self.is_running = False
        logger.info("[Simulator] Traffic simulator stopped.")
        return True

    def generate_single_packet(self, attack_type_override: Optional[str] = None) -> Dict[str, Any]:
        """Generates a synthetic raw packet feature dictionary."""
        if attack_type_override:
            profile = next((p for p in ATTACK_SIMULATION_PROFILES if p["type"] == attack_type_override), ATTACK_SIMULATION_PROFILES[0])
        else:
            weights = [p["weight"] for p in ATTACK_SIMULATION_PROFILES]
            profile = random.choices(ATTACK_SIMULATION_PROFILES, weights=weights, k=1)[0]
            
        atype = profile["type"]
        src_ip = profile["src_ip"] + str(random.randint(2, 254))
        dst_ip = profile["dst_ip"]
        dst_port = profile["port"] if profile["port"] != 9999 else random.randint(1024, 65535)
        src_port = random.randint(1024, 65535)
        proto = profile["proto"]
        service = profile["service"]
        flag = profile["flag"]
        
        # Configure features matching attack type
        if atype == "normal":
            duration = random.randint(0, 5)
            src_bytes = random.randint(100, 2000)
            dst_bytes = random.randint(200, 5000)
            count = random.randint(1, 10)
            srv_count = random.randint(1, 10)
            serror_rate = 0.0
            logged_in = 1
            num_failed_logins = 0
            hot = 0
            num_compromised = 0
            root_shell = 0
        elif atype == "dos":
            duration = 0
            src_bytes = random.randint(0, 60)
            dst_bytes = 0
            count = random.randint(200, 500)
            srv_count = random.randint(200, 500)
            serror_rate = 1.0
            logged_in = 0
            num_failed_logins = 0
            hot = 0
            num_compromised = 0
            root_shell = 0
        elif atype == "probe":
            duration = random.randint(0, 10)
            src_bytes = random.randint(0, 100)
            dst_bytes = 0
            count = random.randint(50, 150)
            srv_count = random.randint(1, 5)
            serror_rate = 0.8
            logged_in = 0
            num_failed_logins = 0
            hot = 0
            num_compromised = 0
            root_shell = 0
        elif atype == "r2l":
            duration = random.randint(2, 30)
            src_bytes = random.randint(200, 1500)
            dst_bytes = random.randint(100, 500)
            count = random.randint(1, 15)
            srv_count = random.randint(1, 5)
            serror_rate = 0.0
            logged_in = 0
            num_failed_logins = random.randint(3, 10)
            hot = random.randint(1, 3)
            num_compromised = 0
            root_shell = 0
        elif atype == "u2r":
            duration = random.randint(5, 60)
            src_bytes = random.randint(1000, 5000)
            dst_bytes = random.randint(2000, 10000)
            count = 1
            srv_count = 1
            serror_rate = 0.0
            logged_in = 1
            num_failed_logins = 0
            hot = random.randint(3, 8)
            num_compromised = random.randint(2, 6)
            root_shell = 1
        else: # Zero-Day Anomaly
            duration = 120
            src_bytes = 99999 # Unusually large payload
            dst_bytes = 88888
            count = 42
            srv_count = 42
            serror_rate = 0.5
            logged_in = 0
            num_failed_logins = 0
            hot = 9
            num_compromised = 5
            root_shell = 0

        return {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "duration": duration,
            "protocol_type": proto,
            "service": service,
            "flag": flag,
            "src_bytes": src_bytes,
            "dst_bytes": dst_bytes,
            "land": 0,
            "wrong_fragment": 0,
            "urgent": 0,
            "hot": hot,
            "num_failed_logins": num_failed_logins,
            "logged_in": logged_in,
            "num_compromised": num_compromised,
            "root_shell": root_shell,
            "su_attempted": 0,
            "num_root": num_compromised,
            "num_file_creations": 0,
            "num_shells": 0,
            "num_access_files": 0,
            "num_outbound_cmds": 0,
            "is_host_login": 0,
            "is_guest_login": 0,
            "count": count,
            "srv_count": srv_count,
            "serror_rate": serror_rate,
            "srv_serror_rate": serror_rate,
            "rerror_rate": 0.0,
            "srv_rerror_rate": 0.0,
            "same_srv_rate": 0.8,
            "diff_srv_rate": 0.2,
            "srv_diff_host_rate": 0.1,
            "dst_host_count": min(255, count * 2),
            "dst_host_srv_count": min(255, srv_count * 2),
            "dst_host_same_srv_rate": 0.8,
            "dst_host_diff_srv_rate": 0.2,
            "dst_host_same_src_port_rate": 0.5,
            "dst_host_srv_diff_host_rate": 0.1,
            "dst_host_serror_rate": serror_rate,
            "dst_host_srv_serror_rate": serror_rate,
            "dst_host_rerror_rate": 0.0,
            "dst_host_srv_rerror_rate": 0.0
        }

    def _simulation_loop(self) -> None:
        """Continuous background simulation loop processing synthetic traffic through the pipeline."""
        while self.is_running:
            try:
                raw_packet = self.generate_single_packet()
                self.packet_count += 1
                
                # Check if pipeline is ready
                if not pipeline.is_ready:
                    pipeline.load_pipeline()
                    
                if pipeline.is_ready:
                    inference_result = pipeline.predict_packet(raw_packet)
                    db = SessionLocal()
                    try:
                        process_prediction_and_alert(db, raw_packet, inference_result)
                    finally:
                        db.close()
            except Exception as e:
                logger.error(f"[Simulator] Error in simulation loop: {e}")
                
            time.sleep(self.interval)


simulator = PacketSimulator()
