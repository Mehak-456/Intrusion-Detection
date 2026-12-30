"""
Risk Assessment Engine for RNIDS.
Computes a calibrated, non-saturating Risk Score (0-100 scale) and Severity Level
(Low 0-30, Medium 31-69, High 70-100) so threats spread meaningfully by urgency
instead of clipping to 100.
"""

import math
from typing import Dict, Any

# (Service Name, Scaled Port Urgency Bonus 0-10)
VULNERABLE_PORTS = {
    21: ("FTP", 6),
    22: ("SSH", 8),
    23: ("Telnet", 10),
    25: ("SMTP", 4),
    53: ("DNS", 3),
    80: ("HTTP", 4),
    443: ("HTTPS", 2),
    1433: ("MSSQL", 8),
    3306: ("MySQL", 8),
    3389: ("RDP", 10),
    8080: ("HTTP-Proxy", 4),
}

RECOMMENDATIONS = {
    "dos": "Block source IP address at firewall; enable SYN cookies; rate-limit incoming TCP connections.",
    "ddos": "Enable upstream DDoS mitigation / rate-limiting; enable SYN cookies; aggregate and filter offending traffic.",
    "probe": "Restrict port scanning activity; update firewall rules; inspect source IP for reconnaissance behavior.",
    "portscan": "Restrict port scanning activity; update firewall rules; inspect source IP for reconnaissance behavior.",
    "bruteforce": "Enforce strong MFA and account lockout; rate-limit SSH/FTP/auth endpoints; block offending source IP.",
    "webattack": "Inspect HTTP logs for SQLi/XSS/brute-force payloads; enforce WAF rules and input validation.",
    "botnet": "Isolate infected host immediately; block suspected C&C destination IPs/domains; run endpoint malware scan.",
    "infiltration": "HIGH PRIORITY: Isolate targeted host immediately; investigate lateral movement and unauthorized remote access.",
    "heartbleed": "HIGH PRIORITY: Patch OpenSSL immediately, rotate TLS keys/certificates, and inspect memory-leak attempts.",
    "r2l": "Enforce strong multi-factor authentication; block IP; inspect system auth logs for brute-force attempts.",
    "u2r": "HIGH PRIORITY: Isolate targeted host immediately; check root privilege escalation logs and unauthorized shell creation.",
    "zero-day anomaly": "ANOMALY DETECTED: Unknown traffic pattern flagged by Autoencoder. Quarantine flow and inspect packet payload.",
    "normal": "No security action required. Traffic consistent with normal network baseline.",
}


def calculate_risk_score(
    classification: str,
    rf_confidence: float,
    ae_mse: float,
    ae_threshold: float,
    dst_port: int = 0,
    src_bytes: int = 0,
) -> Dict[str, Any]:
    """Calculates a calibrated risk score (0-100), severity class, and security recommendation.

    Important: Model confidence, AE ratio, port, and payload bonuses are ONLY added for
    attack/anomaly classes so normal traffic stays Low (<= 30) and never raises alerts.
    """
    cls_lower = classification.lower()
    is_normal = (cls_lower == "normal")

    if is_normal:
        base_score, conf_cap, ae_cap, port_scale, payload_bonus = 5.0, 0.0, 0.0, 0.0, 0.0
    elif "portscan" in cls_lower or "probe" in cls_lower:
        base_score, conf_cap, ae_cap, port_scale, payload_bonus = 32.0, 8.0, 10.0, 0.8, 2.0
    elif "ddos" in cls_lower:
        base_score, conf_cap, ae_cap, port_scale, payload_bonus = 56.0, 10.0, 12.0, 0.8, 3.0
    elif "dos" in cls_lower:
        base_score, conf_cap, ae_cap, port_scale, payload_bonus = 50.0, 10.0, 12.0, 0.8, 3.0
    elif "bruteforce" in cls_lower:
        base_score, conf_cap, ae_cap, port_scale, payload_bonus = 58.0, 10.0, 10.0, 1.0, 2.0
    elif "webattack" in cls_lower:
        base_score, conf_cap, ae_cap, port_scale, payload_bonus = 60.0, 10.0, 10.0, 0.8, 3.0
    elif "zero-day" in cls_lower:
        base_score, conf_cap, ae_cap, port_scale, payload_bonus = 58.0, 6.0, 14.0, 0.8, 4.0
    elif "r2l" in cls_lower:
        base_score, conf_cap, ae_cap, port_scale, payload_bonus = 62.0, 10.0, 10.0, 1.0, 3.0
    elif "botnet" in cls_lower:
        base_score, conf_cap, ae_cap, port_scale, payload_bonus = 68.0, 10.0, 10.0, 0.6, 3.0
    elif "heartbleed" in cls_lower:
        base_score, conf_cap, ae_cap, port_scale, payload_bonus = 74.0, 10.0, 8.0, 0.5, 2.0
    elif "infiltration" in cls_lower:
        base_score, conf_cap, ae_cap, port_scale, payload_bonus = 75.0, 10.0, 10.0, 0.5, 3.0
    elif "u2r" in cls_lower:
        base_score, conf_cap, ae_cap, port_scale, payload_bonus = 72.0, 10.0, 10.0, 0.5, 2.0
    else:
        base_score, conf_cap, ae_cap, port_scale, payload_bonus = 40.0, 8.0, 10.0, 0.6, 2.0

    # ML Confidence Weight (attack / anomaly classes only)
    confidence_weight = max(0.0, min(1.0, float(rf_confidence))) * conf_cap

    # Smooth logarithmic Autoencoder MSE ratio bonus (avoids instant clipping to max)
    mse_ratio = (ae_mse / ae_threshold) if ae_threshold > 0 else 0.0
    if not is_normal and mse_ratio > 1.0:
        ae_weight = min(ae_cap, ae_cap * (math.log1p(mse_ratio - 1.0) / math.log1p(12.0)))
    else:
        ae_weight = 0.0

    # Scaled Vulnerable Target Port Weight (attacks only)
    port_name, raw_port_weight = VULNERABLE_PORTS.get(dst_port, ("Other", 0))
    port_weight = float(raw_port_weight) * port_scale

    # Payload Size Weight (attacks only)
    payload_weight = payload_bonus if (not is_normal and src_bytes > 10000) else 0.0

    # Total Score Calculation (spread across Low / Medium / High without saturating at 100)
    total_score = min(100.0, base_score + confidence_weight + ae_weight + port_weight + payload_weight)
    total_score = round(max(0.0, total_score), 1)

    # Determine Severity Category
    if total_score >= 70.0:
        severity = "High"
    elif total_score >= 31.0:
        severity = "Medium"
    else:
        severity = "Low"

    if is_normal:
        recommendation = RECOMMENDATIONS["normal"]
    else:
        rec_key = next((k for k in RECOMMENDATIONS if k != "normal" and k in cls_lower), None)
        recommendation = RECOMMENDATIONS.get(rec_key, RECOMMENDATIONS["dos"])

    return {
        "risk_score": total_score,
        "severity": severity,
        "recommendation": recommendation,
        "target_port_service": port_name,
    }
