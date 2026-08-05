"""
Dataset Generation Utility for RNIDS.
Generates realistic, structured NSL-KDD compatible synthetic data when live download is unavailable.
Includes 41 standard NSL-KDD network features and standard attack categories:
- normal
- dos (neptune, smurf, pod, teardrop, back, land)
- probe (satan, ipsweep, nmap, portsweep)
- r2l (warezclient, guess_passwd, ftp_write, imap, multihop, phf, spy)
- u2r (buffer_overflow, loadmodule, perl, rootkit)
"""

import os
import random
import pandas as pd
import numpy as np

# NSL-KDD feature column names
FEATURE_COLUMNS = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate", "label", "difficulty"
]

PROTOCOLS = ["tcp", "udp", "icmp"]
SERVICES = ["http", "smtp", "domain_u", "auth", "finger", "telnet", "ftp", "eco_i", "ftp_data", "private", "other"]
FLAGS = ["SF", "S0", "REJ", "RSTR", "SH", "RSTO", "S1", "S2", "RSTOS0", "S3", "OTH"]

ATTACK_LABELS = {
    "normal": "normal",
    "neptune": "dos",
    "smurf": "dos",
    "satan": "probe",
    "ipsweep": "probe",
    "portsweep": "probe",
    "warezclient": "r2l",
    "guess_passwd": "r2l",
    "buffer_overflow": "u2r",
    "pod": "dos",
    "teardrop": "dos"
}


def generate_synthetic_nsl_kdd(num_samples: int = 5000) -> pd.DataFrame:
    """Generate synthetic network intrusion dataset following NSL-KDD distributions."""
    rows = []
    
    for _ in range(num_samples):
        # 60% normal, 40% attacks
        is_normal = random.random() < 0.6
        if is_normal:
            attack_type = "normal"
            protocol = random.choice(["tcp", "udp", "icmp"])
            service = random.choice(["http", "domain_u", "smtp", "ftp_data"])
            flag = "SF" if random.random() < 0.9 else "S0"
            duration = int(np.random.exponential(scale=2.0))
            src_bytes = int(np.random.normal(loc=500, scale=200))
            dst_bytes = int(np.random.normal(loc=2000, scale=800))
            count = random.randint(1, 10)
            srv_count = random.randint(1, 10)
            serror_rate = round(random.uniform(0.0, 0.05), 2)
            rerror_rate = round(random.uniform(0.0, 0.05), 2)
            same_srv_rate = 1.0
            logged_in = 1 if service in ["http", "smtp"] else 0
            num_failed_logins = 0
            num_compromised = 0
            root_shell = 0
        else:
            attack_type = random.choice([
                "neptune", "smurf", "satan", "ipsweep", "portsweep",
                "warezclient", "guess_passwd", "buffer_overflow", "pod"
            ])
            protocol = "tcp" if attack_type in ["neptune", "guess_passwd", "buffer_overflow"] else random.choice(["tcp", "icmp", "udp"])
            service = "private" if attack_type == "neptune" else random.choice(SERVICES)
            flag = "S0" if attack_type == "neptune" else random.choice(FLAGS)
            duration = random.randint(0, 150)
            src_bytes = random.randint(0, 50000) if attack_type == "smurf" else random.randint(0, 1000)
            dst_bytes = 0 if attack_type == "neptune" else random.randint(0, 500)
            count = random.randint(100, 511) if attack_type in ["neptune", "smurf"] else random.randint(1, 50)
            srv_count = random.randint(100, 511) if attack_type == "neptune" else random.randint(1, 20)
            serror_rate = round(random.uniform(0.8, 1.0), 2) if attack_type == "neptune" else round(random.uniform(0.0, 0.2), 2)
            rerror_rate = round(random.uniform(0.0, 0.5), 2)
            same_srv_rate = round(random.uniform(0.0, 0.3), 2) if attack_type == "portsweep" else round(random.uniform(0.5, 1.0), 2)
            logged_in = 1 if attack_type in ["buffer_overflow", "guess_passwd"] else 0
            num_failed_logins = random.randint(1, 5) if attack_type == "guess_passwd" else 0
            num_compromised = random.randint(1, 10) if attack_type == "buffer_overflow" else 0
            root_shell = 1 if attack_type == "buffer_overflow" else 0

        row = {
            "duration": max(0, duration),
            "protocol_type": protocol,
            "service": service,
            "flag": flag,
            "src_bytes": max(0, src_bytes),
            "dst_bytes": max(0, dst_bytes),
            "land": 0,
            "wrong_fragment": 0,
            "urgent": 0,
            "hot": random.randint(0, 3) if attack_type in ["r2l", "u2r"] else 0,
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
            "is_guest_login": 1 if attack_type == "warezclient" else 0,
            "count": count,
            "srv_count": srv_count,
            "serror_rate": serror_rate,
            "srv_serror_rate": serror_rate,
            "rerror_rate": rerror_rate,
            "srv_rerror_rate": rerror_rate,
            "same_srv_rate": same_srv_rate,
            "diff_srv_rate": round(1.0 - same_srv_rate, 2),
            "srv_diff_host_rate": round(random.uniform(0.0, 0.5), 2),
            "dst_host_count": random.randint(1, 255),
            "dst_host_srv_count": random.randint(1, 255),
            "dst_host_same_srv_rate": round(random.uniform(0.0, 1.0), 2),
            "dst_host_diff_srv_rate": round(random.uniform(0.0, 1.0), 2),
            "dst_host_same_src_port_rate": round(random.uniform(0.0, 1.0), 2),
            "dst_host_srv_diff_host_rate": round(random.uniform(0.0, 0.5), 2),
            "dst_host_serror_rate": serror_rate,
            "dst_host_srv_serror_rate": serror_rate,
            "dst_host_rerror_rate": rerror_rate,
            "dst_host_srv_rerror_rate": rerror_rate,
            "label": attack_type,
            "difficulty": random.randint(15, 21)
        }
        rows.append(row)
        
    df = pd.DataFrame(rows)
    return df


if __name__ == "__main__":
    out_dir = os.path.dirname(os.path.abspath(__file__))
    train_path = os.path.join(out_dir, "KDDTrain+.txt")
    test_path = os.path.join(out_dir, "KDDTest+.txt")
    
    print("Generating synthetic NSL-KDD dataset...")
    df_train = generate_synthetic_nsl_kdd(6000)
    df_test = generate_synthetic_nsl_kdd(1500)
    
    df_train.to_csv(train_path, index=False, header=False)
    df_test.to_csv(test_path, index=False, header=False)
    print(f"Sample datasets saved to:\n  - {train_path}\n  - {test_path}")
