"""Threat Classification Engine for NetShield AI.

Computes a 0-100 threat score, severity tier (CRITICAL/HIGH/MEDIUM/LOW/INFO),
traffic classification (Normal traffic / Suspicious activity / IDS alert /
Confirmed test attack), and a human-readable explanation for every decision.
"""

from dataclasses import dataclass
from typing import Optional

TEST_INDICATORS = ("testmyids", "eicar", "9000007")

HIGH_RISK_CATEGORIES = {
    "a network trojan was detected": 25,
    "attempted administrator privilege gain": 20,
    "web application attack": 20,
    "attempted denial of service": 18,
    "attempted information leak": 15,
    "attempted-recon": 12,
}


@dataclass
class ThreatAssessment:
    threat_score: int
    severity: str
    classification: str
    explanation: str


def classify_event(
    event_type: str,
    suricata_severity: Optional[int] = None,
    category: Optional[str] = None,
    signature: Optional[str] = None,
    recent_src_count: int = 1,
    dest_port: Optional[int] = None,
    http_host: Optional[str] = None,
    dns_query: Optional[str] = None,
) -> ThreatAssessment:
    """Analyze a parsed EVE event and return a transparent threat assessment."""
    score = 0
    reasons: list[str] = []

    sig_lower = (signature or "").lower()
    cat_lower = (category or "").lower()
    host_lower = (http_host or "").lower()
    dns_lower = (dns_query or "").lower()

    # 1. Check controlled test indicators first
    is_test_indicator = any(
        ind in sig_lower or ind in host_lower or ind in dns_lower
        for ind in TEST_INDICATORS
    )
    if is_test_indicator:
        score += 45
        reasons.append("Matched controlled test indicator (safe verification traffic)")

    # 2. Suricata alert severity (1 = highest, 3 = lowest in Suricata)
    if event_type == "alert":
        if suricata_severity == 1:
            score += 45
            reasons.append("Suricata severity 1 (high-priority signature match)")
        elif suricata_severity == 2:
            score += 30
            reasons.append("Suricata severity 2 (medium-priority signature match)")
        elif suricata_severity == 3:
            score += 18
            reasons.append("Suricata severity 3 (low-priority signature match)")
        else:
            score += 20
            reasons.append("IDS alert event triggered")
    else:
        reasons.append(f"Baseline telemetry event ({event_type})")

    # 3. Category weight
    for cat_key, bonus in HIGH_RISK_CATEGORIES.items():
        if cat_key in cat_lower:
            score += bonus
            reasons.append(f"High-risk category '{category}' (+{bonus})")
            break

    # 4. Repeated suspicious activity / connection frequency
    if recent_src_count >= 10:
        score += 25
        reasons.append(f"High frequency from source IP ({recent_src_count} recent events, +25)")
    elif recent_src_count >= 4:
        score += 12
        reasons.append(f"Repeated activity from source IP ({recent_src_count} recent events, +12)")

    # 5. Suspicious port or DNS anomaly heuristics on non-alert telemetry
    if dest_port in (4444, 1337, 31337):
        score += 20
        reasons.append(f"Uncommon destination port {dest_port} (+20)")

    if dns_lower and len(dns_lower.split(".")[0]) >= 40:
        score += 20
        reasons.append("Long DNS label >= 40 chars (potential tunneling indicator, +20)")

    # Clamp score 0..100
    score = max(0, min(100, score))

    # Determine severity tier
    if score >= 80:
        severity = "CRITICAL"
    elif score >= 60:
        severity = "HIGH"
    elif score >= 35:
        severity = "MEDIUM"
    elif score >= 15:
        severity = "LOW"
    else:
        severity = "INFO"

    # Differentiate traffic classification
    if is_test_indicator:
        classification = "Confirmed test attack"
    elif event_type == "alert" and score >= 60:
        classification = "IDS alert"
    elif event_type == "alert" or score >= 25:
        classification = "Suspicious activity"
    else:
        classification = "Normal traffic"

    explanation = "; ".join(reasons) + f" => Final Score: {score}/100 ({severity}, {classification})."
    return ThreatAssessment(
        threat_score=score,
        severity=severity,
        classification=classification,
        explanation=explanation,
    )
