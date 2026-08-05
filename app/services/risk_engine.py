"""
Risk Assessment Engine for RNIDS.
Computes a normalized Risk Score (0-100 scale) and Severity Level (Low, Medium, High)
based on ML prediction confidence, Autoencoder reconstruction anomaly, port vulnerability, and payload statistics.
"""

from typing import Dict, Any

VULNERABLE_PORTS = {
    21: ("FTP", 15),
    22: ("SSH", 20),
    23: ("Telnet", 25),
    25: ("SMTP", 10),
    53: ("DNS", 10),
    80: ("HTTP", 10),
    443: ("HTTPS", 5),
    1433: ("MSSQL", 20),
    3306: ("MySQL", 20),
    3389: ("RDP", 25),
    8080: ("HTTP-Proxy", 10)
}

RECOMMENDATIONS = {
    "dos": "Block source IP address at firewall; enable SYN cookies; rate-limit incoming TCP connections.",
    "probe": "Restrict port scanning activity; update firewall rules; inspect source IP for reconnaissance behavior.",
    "r2l": "Enforce strong multi-factor authentication; block IP; inspect system auth logs for brute-force attempts.",
    "u2r": "CRITICAL: Isolate targeted host immediately; check root privilege escalation logs and unauthorized shell creation.",
    "zero-day anomaly": "HIGH RISK: Unknown network traffic anomaly detected by Autoencoder. Quarantine flow and analyze packet payload.",
    "normal": "No security action required. Traffic consistent with normal network baseline."
}


def calculate_risk_score(
    classification: str,
    rf_confidence: float,
    ae_mse: float,
    ae_threshold: float,
    dst_port: int = 0,
    src_bytes: int = 0
) -> Dict[str, Any]:
    """Calculates risk score (0-100), severity class, and security recommendation."""
    cls_lower = classification.lower()
    
    if cls_lower == "normal":
        base_score = 10.0
    elif "zero-day" in cls_lower:
        base_score = 75.0
    elif "u2r" in cls_lower:
        base_score = 90.0
    elif "r2l" in cls_lower:
        base_score = 80.0
    elif "dos" in cls_lower:
        base_score = 70.0
    elif "probe" in cls_lower:
        base_score = 50.0
    else:
        base_score = 40.0

    # ML Confidence Weight (+0 to +15)
    confidence_weight = rf_confidence * 15.0
    
    # Autoencoder Reconstruction Multiplier (+0 to +20)
    mse_ratio = (ae_mse / ae_threshold) if ae_threshold > 0 else 1.0
    if mse_ratio > 1.0:
        ae_weight = min(20.0, (mse_ratio - 1.0) * 10.0 + 10.0)
    else:
        ae_weight = 0.0

    # Vulnerable Target Port Weight (+0 to +25)
    port_name, port_weight = VULNERABLE_PORTS.get(dst_port, ("Other", 0))

    # Payload Size Weight
    payload_weight = 5.0 if src_bytes > 10000 else 0.0

    # Total Score Calculation
    total_score = min(100.0, base_score + confidence_weight + ae_weight + port_weight + payload_weight)
    total_score = round(max(0.0, total_score), 1)

    # Determine Severity Category
    if total_score >= 70.0:
        severity = "High"
    elif total_score >= 31.0:
        severity = "Medium"
    else:
        severity = "Low"

    # Actionable Recommendation
    rec_key = next((k for k in RECOMMENDATIONS if k in cls_lower), "dos" if total_score > 50 else "normal")
    recommendation = RECOMMENDATIONS.get(rec_key, RECOMMENDATIONS["normal"])

    return {
        "risk_score": total_score,
        "severity": severity,
        "recommendation": recommendation,
        "target_port_service": port_name
    }
