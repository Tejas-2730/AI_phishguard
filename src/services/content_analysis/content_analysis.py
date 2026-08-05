import re
import logging
from typing import Any, Dict

logger = logging.getLogger(__name__)

class AIContentAnalysisService:
    def analyze_content(self, html_body: str) -> Dict[str, Any]:
        """
        Scans DOM text to evaluate language urgency levels and money-back guarantees.
        """
        # Urgency tags
        urgency_regex = r"(act fast|hurry up|ends today|limited time|last chance|running out|dont wait)"
        urgency_matches = re.findall(urgency_regex, html_body, re.I)
        urgency_count = len(urgency_matches)

        # Fear / pressure tactics
        fear_regex = r"(suspicious activity|account locked|suspended|legal action|avoid penalty|compromised)"
        fear_matches = re.findall(fear_regex, html_body, re.I)
        fear_count = len(fear_matches)

        # Claimed guarantees
        guarantee_regex = r"(100% money back|money back guarantee|satisfaction guaranteed|risk free guarantee|no risk refund)"
        guarantees_found = re.findall(guarantee_regex, html_body, re.I)
        guarantee_count = len(guarantees_found)

        # Compute Content Trust Score (out of 100)
        # Higher count of urgency & fear reduces trust score. Guarantees count adds minor check value if policies exist,
        # but excessive guarantee statements on anonymous pages are often scam signals.
        trust_score = 100
        trust_score -= min(30, urgency_count * 8)
        trust_score -= min(40, fear_count * 15)

        if guarantee_count > 3:
            # Excessive guarantees
            trust_score -= 15

        trust_score = max(5, trust_score)

        return {
            "content_trust_score": trust_score,
            "urgency_count": urgency_count,
            "fear_tactics_count": fear_count,
            "guarantee_claims_count": guarantee_count
        }
