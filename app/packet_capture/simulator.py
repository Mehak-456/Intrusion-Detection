"""
Real-Time Network Traffic Simulator for RNIDS.
Generates CICIDS2017-compatible normal web/DNS/NTP/HTTPS flows and attack patterns
(DoS, Port Scans, Brute Force/R2L, Bot/Infiltration/U2R, Zero-Day anomalies) for
zero-permission demonstration on any OS.

Note: Simulator output is strictly synthetic and clearly labeled as simulation mode.
It is NEVER used to train or calibrate the Autoencoder (which trains strictly on
real CICIDS2017 BENIGN flows).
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
    # 60% Normal Traffic (weighted across top real NSL-KDD normal service profiles)
    {"type": "normal", "weight": 45, "src_ip": "192.168.1.", "dst_ip": "10.0.0.15", "port": 80, "proto": "tcp", "service": "http", "flag": "SF"},
    {"type": "normal", "weight": 15, "src_ip": "192.168.1.", "dst_ip": "8.8.8.8", "port": 53, "proto": "udp", "service": "domain_u", "flag": "SF"},

    # 15% DoS Attack (Neptune / SYN Flood)
    {"type": "dos", "weight": 15, "src_ip": "172.16.0.", "dst_ip": "10.0.0.10", "port": 80, "proto": "tcp", "service": "private", "flag": "S0"},

    # 10% Probe (Port Scan / Satan)
    {"type": "probe", "weight": 10, "src_ip": "45.33.32.", "dst_ip": "10.0.0.1", "port": 22, "proto": "tcp", "service": "private", "flag": "REJ"},

    # 8% R2L (Real KDDTrain+ warezclient & guess_passwd profiles)
    {"type": "r2l", "weight": 5, "src_ip": "198.51.100.", "dst_ip": "10.0.0.5", "port": 20, "proto": "tcp", "service": "ftp_data", "flag": "SF"},
    {"type": "r2l", "weight": 3, "src_ip": "198.51.100.", "dst_ip": "10.0.0.5", "port": 23, "proto": "tcp", "service": "telnet", "flag": "RSTO"},

    # 4% U2R (Real KDDTrain+ buffer_overflow/rootkit telnet profile)
    {"type": "u2r", "weight": 4, "src_ip": "10.0.0.100", "dst_ip": "10.0.0.1", "port": 23, "proto": "tcp", "service": "telnet", "flag": "SF"},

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
        """Generates a synthetic raw packet feature dictionary matching NSL-KDD distributions."""
        if attack_type_override:
            matching = [p for p in ATTACK_SIMULATION_PROFILES if p["type"] == attack_type_override]
            profile = random.choice(matching) if matching else ATTACK_SIMULATION_PROFILES[0]
        else:
            weights = [p["weight"] for p in ATTACK_SIMULATION_PROFILES]
            profile = random.choices(ATTACK_SIMULATION_PROFILES, weights=weights, k=1)[0]

        atype = profile["type"]
        src_ip = profile["src_ip"] + str(random.randint(2, 254)) if profile["src_ip"].endswith(".") else profile["src_ip"]
        dst_ip = profile["dst_ip"]
        dst_port = profile["port"] if profile["port"] != 9999 else random.randint(1024, 65535)
        src_port = random.randint(1024, 65535)
        proto = profile["proto"]
        service = profile["service"]
        flag = profile["flag"]

        # Defaults aligned with real NSL-KDD normal connection rates
        same_srv_rate = 1.0
        diff_srv_rate = 0.0
        srv_diff_host_rate = 0.0
        dst_host_count = random.randint(80, 255)
        dst_host_srv_count = 255
        dst_host_same_srv_rate = 1.0
        dst_host_diff_srv_rate = 0.0
        dst_host_same_src_port_rate = 0.01
        dst_host_srv_diff_host_rate = 0.0
        rerror_rate = 0.0

        if atype == "normal":
            duration = 0
            if proto == "tcp" and service == "http":
                src_bytes = random.randint(180, 350)
                dst_bytes = random.randint(250, 4500)
                count = random.randint(1, 15)
                srv_count = count
                logged_in = 1
                dst_host_count = random.randint(50, 255)
                dst_host_srv_count = random.randint(200, 255)
                dst_host_same_src_port_rate = 0.01
            else:
                # UDP domain_u (DNS) profile from real KDDTrain+ normal rows
                src_bytes = random.randint(40, 50)
                dst_bytes = random.randint(45, 160)
                count = random.randint(1, 10)
                srv_count = count
                logged_in = 0
                dst_host_count = random.randint(150, 255)
                dst_host_srv_count = random.randint(180, 255)
                dst_host_same_src_port_rate = 0.01
            serror_rate = 0.0
            num_failed_logins = 0
            hot = 0
            num_compromised = 0
            root_shell = 0
        elif atype == "dos":
            duration = 0
            src_bytes = 0
            dst_bytes = 0
            count = random.randint(200, 500)
            srv_count = random.randint(1, 20)
            serror_rate = 1.0
            same_srv_rate = 0.05
            diff_srv_rate = 0.07
            dst_host_count = 255
            dst_host_srv_count = random.randint(1, 20)
            dst_host_same_srv_rate = 0.05
            dst_host_diff_srv_rate = 0.07
            dst_host_same_src_port_rate = 0.0
            logged_in = 0
            num_failed_logins = 0
            hot = 0
            num_compromised = 0
            root_shell = 0
        elif atype == "probe":
            duration = random.randint(0, 5)
            src_bytes = 0
            dst_bytes = 0
            count = random.randint(100, 300)
            srv_count = random.randint(1, 5)
            serror_rate = 0.0
            rerror_rate = 1.0
            same_srv_rate = 0.05
            diff_srv_rate = 0.85
            dst_host_count = 255
            dst_host_srv_count = random.randint(1, 5)
            dst_host_same_srv_rate = 0.02
            dst_host_diff_srv_rate = 0.85
            dst_host_same_src_port_rate = 0.0
            logged_in = 0
            num_failed_logins = 0
            hot = 0
            num_compromised = 0
            root_shell = 0
        elif atype == "r2l":
            if service == "ftp_data":
                # Real KDDTrain+ warezclient cluster (tcp/ftp_data/SF, median src_bytes=334, dst_host_count=9)
                duration = 0
                src_bytes = random.randint(325, 340)
                dst_bytes = 0
                count = 1
                srv_count = 1
                serror_rate = 0.0
                rerror_rate = 0.0
                same_srv_rate = 1.0
                diff_srv_rate = 0.0
                dst_host_count = random.randint(1, 10)
                dst_host_srv_count = random.randint(25, 55)
                dst_host_same_srv_rate = 1.0
                dst_host_diff_srv_rate = 0.0
                dst_host_same_src_port_rate = 1.0
                logged_in = 1
                num_failed_logins = 0
                hot = 0
            else:
                # Real KDDTrain+ guess_passwd profile (tcp/telnet/RSTO)
                duration = 0
                src_bytes = random.randint(115, 140)
                dst_bytes = random.randint(165, 195)
                count = random.randint(1, 3)
                srv_count = count
                serror_rate = 0.0
                rerror_rate = 1.0
                same_srv_rate = 1.0
                diff_srv_rate = 0.0
                dst_host_count = random.randint(15, 40)
                dst_host_srv_count = dst_host_count
                dst_host_same_srv_rate = 1.0
                dst_host_diff_srv_rate = 0.0
                dst_host_same_src_port_rate = 0.04
                logged_in = 0
                num_failed_logins = random.randint(1, 3)
                hot = 1
            num_compromised = 0
            root_shell = 0
        elif atype == "u2r":
            # Real KDDTrain+ buffer_overflow/loadmodule/rootkit profile (tcp/telnet/SF)
            duration = random.randint(40, 65)
            src_bytes = random.randint(1200, 2000)
            dst_bytes = random.randint(3000, 4600)
            count = 1
            srv_count = 1
            serror_rate = 0.0
            dst_host_count = random.randint(1, 5)
            dst_host_srv_count = random.randint(1, 5)
            dst_host_same_src_port_rate = 1.0
            logged_in = 1
            num_failed_logins = 0
            hot = random.randint(3, 8)
            num_compromised = random.randint(2, 6)
            root_shell = 1
        else:  # Zero-Day Anomaly
            duration = 120
            src_bytes = 99999  # Unusually large payload
            dst_bytes = 88888
            count = 42
            srv_count = 42
            serror_rate = 0.5
            same_srv_rate = 0.8
            diff_srv_rate = 0.2
            srv_diff_host_rate = 0.1
            dst_host_count = 84
            dst_host_srv_count = 84
            dst_host_same_srv_rate = 0.8
            dst_host_diff_srv_rate = 0.2
            dst_host_same_src_port_rate = 0.5
            dst_host_srv_diff_host_rate = 0.1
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
            "rerror_rate": rerror_rate,
            "srv_rerror_rate": rerror_rate,
            "same_srv_rate": same_srv_rate,
            "diff_srv_rate": diff_srv_rate,
            "srv_diff_host_rate": srv_diff_host_rate,
            "dst_host_count": dst_host_count,
            "dst_host_srv_count": dst_host_srv_count,
            "dst_host_same_srv_rate": dst_host_same_srv_rate,
            "dst_host_diff_srv_rate": dst_host_diff_srv_rate,
            "dst_host_same_src_port_rate": dst_host_same_src_port_rate,
            "dst_host_srv_diff_host_rate": dst_host_srv_diff_host_rate,
            "dst_host_serror_rate": serror_rate,
            "dst_host_srv_serror_rate": serror_rate,
            "dst_host_rerror_rate": rerror_rate,
            "dst_host_srv_rerror_rate": rerror_rate,
            **self._build_cicids_features(atype, dst_port, proto, src_bytes, dst_bytes),
        }

    @staticmethod
    def _build_cicids_features(
        atype: str, dst_port: int, proto: str, src_bytes: int, dst_bytes: int
    ) -> Dict[str, float]:
        """Builds the 21 CICIDS2017 flow features matching `CICIDS_LIVE_FEATURES`."""
        if atype == "normal":
            if proto == "udp":
                # Real Monday BENIGN DNS (53) medians
                fwd_pkts = 2.0
                bwd_pkts = 2.0
                fwd_min = float(random.randint(36, 48))
                fwd_max = fwd_min
                bwd_min = float(random.randint(90, 130))
                bwd_max = bwd_min + float(random.randint(0, 6))
                fwd_len = fwd_pkts * fwd_min
                bwd_len = bwd_pkts * bwd_min
                dur_us = float(random.randint(15000, 95000))
                fwd_mean, fwd_std = fwd_min, 0.0
                bwd_mean, bwd_std = (bwd_min + bwd_max) / 2.0, 2.0
                iat_mean = dur_us / 3.0
                iat_std = iat_mean * 0.4
                iat_max = iat_mean * 1.4
                iat_min = 3.0
            else:
                # Real Monday BENIGN HTTP/HTTPS web request medians
                fwd_pkts = float(random.randint(4, 12))
                bwd_pkts = float(random.randint(4, 12))
                fwd_len = float(random.randint(250, 900))
                bwd_len = float(random.randint(250, 4000))
                fwd_min = 0.0
                fwd_max = round(min(1200.0, fwd_len * 0.6), 2)
                bwd_min = 0.0
                bwd_max = round(min(1460.0, bwd_len * 0.5), 2)
                fwd_mean = round(fwd_len / fwd_pkts, 4)
                bwd_mean = round(bwd_len / bwd_pkts, 4)
                fwd_std = round(fwd_mean * 1.1, 4)
                bwd_std = round(bwd_mean * 1.2, 4)
                dur_us = float(random.randint(120000, 5500000))
                n_iats = max(1.0, fwd_pkts + bwd_pkts - 1.0)
                iat_mean = round(dur_us / n_iats, 4)
                iat_std = round(iat_mean * 0.8, 4)
                iat_max = round(dur_us * 0.45, 4)
                iat_min = float(random.randint(1, 50))
        elif atype == "dos":
            # CICIDS2017 DoS Hulk / DDoS-style high-rate HTTP flood
            fwd_pkts = float(random.randint(5, 10))
            bwd_pkts = float(random.randint(3, 7))
            fwd_len = float(random.randint(20, 400))
            bwd_len = float(random.randint(11500, 11650))
            fwd_min = 0.0
            fwd_max = round(fwd_len, 2)
            bwd_min = 0.0
            bwd_max = float(random.choice([4380, 5840, 7300, 11595]))
            fwd_mean = round(fwd_len / fwd_pkts, 4)
            bwd_mean = round(bwd_len / bwd_pkts, 4)
            fwd_std = round(fwd_mean * 1.5, 4)
            bwd_std = round(bwd_max * 0.6, 4)
            dur_us = float(random.randint(15000, 95000000))
            iat_mean = round(dur_us / max(1.0, fwd_pkts + bwd_pkts - 1.0), 4)
            iat_std = round(iat_mean * 1.3, 4)
            iat_max = round(dur_us * 0.8, 4)
            iat_min = float(random.randint(0, 10))
        elif atype == "probe":
            # CICIDS2017 PortScan (1 fwd, 1 bwd, tiny 0-6 byte RST probe)
            fwd_pkts = 1.0
            bwd_pkts = 1.0
            fwd_len = float(random.choice([0, 2, 6]))
            bwd_len = 6.0
            fwd_min = fwd_len
            fwd_max = fwd_len
            bwd_min = 6.0
            bwd_max = 6.0
            fwd_mean, fwd_std = fwd_len, 0.0
            bwd_mean, bwd_std = 6.0, 0.0
            dur_us = float(random.randint(20, 120))
            iat_mean, iat_std, iat_max, iat_min = dur_us, 0.0, dur_us, dur_us
        elif atype == "r2l":
            # CICIDS2017 FTP/SSH-Patator brute force profile
            fwd_pkts = float(random.randint(18, 25))
            bwd_pkts = float(random.randint(28, 36))
            fwd_len = float(random.randint(1900, 2300))
            bwd_len = float(random.randint(2600, 3100))
            fwd_min = 0.0
            fwd_max = float(random.randint(580, 720))
            bwd_min = 0.0
            bwd_max = float(random.randint(900, 1050))
            fwd_mean = round(fwd_len / fwd_pkts, 4)
            bwd_mean = round(bwd_len / bwd_pkts, 4)
            fwd_std = round(fwd_mean * 1.4, 4)
            bwd_std = round(bwd_mean * 1.6, 4)
            dur_us = float(random.randint(8000000, 15000000))
            iat_mean = round(dur_us / (fwd_pkts + bwd_pkts - 1.0), 4)
            iat_std = round(iat_mean * 1.1, 4)
            iat_max = round(dur_us * 0.2, 4)
            iat_min = 1.0
        elif atype == "u2r":
            # CICIDS2017 Bot / Infiltration profile (high-port 8080 C2 beacon or long exfil)
            dst_port = 8080
            fwd_pkts = float(random.randint(3, 5))
            bwd_pkts = float(random.randint(3, 5))
            fwd_len = float(random.randint(180, 220))
            bwd_len = float(random.randint(110, 150))
            fwd_min = 0.0
            fwd_max = float(random.randint(180, 210))
            bwd_min = 0.0
            bwd_max = float(random.randint(110, 140))
            fwd_mean = round(fwd_len / fwd_pkts, 4)
            bwd_mean = round(bwd_len / bwd_pkts, 4)
            fwd_std = round(fwd_mean * 1.4, 4)
            bwd_std = round(bwd_mean * 1.3, 4)
            dur_us = float(random.randint(45000, 120000))
            iat_mean = round(dur_us / (fwd_pkts + bwd_pkts - 1.0), 4)
            iat_std = round(iat_mean * 0.9, 4)
            iat_max = round(dur_us * 0.5, 4)
            iat_min = 1.0
        else:
            # Novel Zero-Day anomaly (extreme unusual packet sizes & timing unseen in benign CICIDS2017)
            fwd_pkts = 120.0
            bwd_pkts = 110.0
            fwd_len = 1_800_000.0
            bwd_len = 1_500_000.0
            fwd_min = 14000.0
            fwd_max = 18000.0
            bwd_min = 12000.0
            bwd_max = 16000.0
            fwd_mean = 15000.0
            bwd_mean = 13636.36
            fwd_std = 1200.0
            bwd_std = 1100.0
            dur_us = 120_000_000.0
            iat_mean = 524000.0
            iat_std = 420000.0
            iat_max = 5000000.0
            iat_min = 25000.0

        total_pkts = fwd_pkts + bwd_pkts
        total_bytes = fwd_len + bwd_len
        dur_sec = max(1e-6, dur_us / 1_000_000.0)
        return {
            "Destination Port": float(dst_port),
            "Flow Duration": dur_us,
            "Total Fwd Packets": fwd_pkts,
            "Total Backward Packets": bwd_pkts,
            "Total Length of Fwd Packets": fwd_len,
            "Total Length of Bwd Packets": bwd_len,
            "Fwd Packet Length Max": fwd_max,
            "Fwd Packet Length Min": fwd_min,
            "Fwd Packet Length Mean": fwd_mean,
            "Fwd Packet Length Std": fwd_std,
            "Bwd Packet Length Max": bwd_max,
            "Bwd Packet Length Min": bwd_min,
            "Bwd Packet Length Mean": bwd_mean,
            "Bwd Packet Length Std": bwd_std,
            "Flow Bytes/s": round(total_bytes / dur_sec, 4),
            "Flow Packets/s": round(total_pkts / dur_sec, 4),
            "Flow IAT Mean": iat_mean,
            "Flow IAT Std": iat_std,
            "Flow IAT Max": iat_max,
            "Flow IAT Min": iat_min,
            "Average Packet Size": round(total_bytes / max(1.0, total_pkts), 4),
        }

    def _simulation_loop(self) -> None:
        """Continuous background simulation loop processing synthetic traffic through the pipeline."""
        while self.is_running:
            try:
                raw_packet = self.generate_single_packet()
                self.packet_count += 1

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
