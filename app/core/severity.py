"""The ONE place that decides how risky a score is.

Everything that talks about severity (incidents, the dashboard counter, alert messages, AI reports, alert threshold)
reads these numbers. The frontend has a copy in soc-dashboard/src/api.js (riskLevel); a test fails if the two differ."""

CRITICAL_MIN = 85
HIGH_MIN = 65
MEDIUM_MIN = 40


def severity_for(score) -> str:
    """CRITICAL, HIGH, MEDIUM or LOW for a 0-100 risk score."""
    if score >= CRITICAL_MIN:
        return "CRITICAL"
    if score >= HIGH_MIN:
        return "HIGH"
    if score >= MEDIUM_MIN:
        return "MEDIUM"
    return "LOW"
