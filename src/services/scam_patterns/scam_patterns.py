import re
import logging
from typing import Any, Dict, List

logger = logging.getLogger(__name__)

class ScamPatternDetectionService:
    def detect_scam(self, html_body: str, url: str) -> Dict[str, Any]:
        """
        Scans DOM text patterns for specific categories of scam profiles.
        Enhanced with dropshipping, copy-paste images, romance scam,
        fake support, refund scam detection.
        """
        html_lower = html_body.lower() if html_body else ""
        
        # Define patterns - Phase 6 enhanced
        scams: List[Dict[str, Any]] = [
            {
                "type": "Crypto Scam",
                "keywords": r"(crypto investment|guaranteed profit|bitcoin doubler|btc return|deposit blockchain|send crypto|eth mining|crypto wallet hack)",
                "reason": "Offers guaranteed quick returns via blockchain crypto wallets."
            },
            {
                "type": "Investment Scam",
                "keywords": r"(high yield investment|guaranteed gains|invest and double|return on capital|arbitrage profit|risk free profit|passive income guaranteed)",
                "reason": "Promotes high-yield financial promises with no registry filings."
            },
            {
                "type": "Fake Giveaway / Lottery",
                "keywords": r"(won the lottery|claim free gift|gift card winner|cash award winner|congratulations you won|you are the lucky|claim your prize)",
                "reason": "Requires fee payments or data submission to claim fake prizes."
            },
            {
                "type": "Subscription Trap",
                "keywords": r"(free trial shipping|automatic renewal billing|rebill subscription|monthly membership trap|hidden subscription|free trial then)",
                "reason": "Hides recurring billing charges behind nominal shipping trials."
            },
            {
                "type": "Counterfeit Products",
                "keywords": r"(replica watches|cheap designer bags|original duplicate|fake brand outlet|1:1 replica|high quality replica|knockoff)",
                "reason": "Disguises knockoff branded items with extreme markdowns."
            },
            # Phase 6 enhanced patterns
            {
                "type": "Dropshipping Store",
                "keywords": r"(free shipping worldwide|order from china|aliexpress|dropshipping|long delivery time|ships from china|processing time)",
                "reason": "Long shipping times and Chinese sourcing suggest a dropshipping operation with limited buyer protection."
            },
            {
                "type": "Romance Scam",
                "keywords": r"(dating|single|find love|soulmate|mail order bride|foreign bride|find a partner|matchmaking)",
                "reason": "Romance scams trick victims into sending money to fake romantic interests."
            },
            {
                "type": "Fake Customer Support",
                "keywords": r"(24/7 support|live chat support|customer helpline|support number|toll free|help desk|call us now)",
                "reason": "Fake support pages collect personal information under the guise of customer service."
            },
            {
                "type": "Refund / Recovery Scam",
                "keywords": r"(refund processing|claim your refund|money back claim|refund department|compensation claim|recovery service)",
                "reason": "Refund scams trick victims into paying fees to claim non-existent refunds."
            },
            {
                "type": "Phishing / Credential Theft",
                "keywords": r"(verify your account|confirm identity|login required|account suspended|unlock account|security alert|verify email|update payment)",
                "reason": "These pages attempt to steal login credentials through fake security alerts."
            },
        ]

        detected_scam_type = "None"
        scam_confidence = 0.0
        scam_reason = "No known scam signatures identified on the domain."
        all_matches: Dict[str, int] = {}
        detected_patterns: List[str] = []
        scam_probability = 0.0

        for scam in scams:
            matches = re.findall(scam["keywords"], html_lower, re.I)
            count = len(matches)
            if count > 0:
                all_matches[scam["type"]] = count
                detected_patterns.append(scam["type"])
                if count > all_matches.get(detected_scam_type, 0):
                    detected_scam_type = scam["type"]
                    scam_confidence = min(0.95, 0.35 + (count * 0.12))
                    scam_reason = scam["reason"]

        # Also check domain names for typosquatting indicators
        domain_indicators = re.search(r"(-login|-verify|-update|-wallet|free-|secure-|account-|signin-)", url.lower())
        if detected_scam_type == "None" and domain_indicators:
            detected_scam_type = "Phishing Redirect"
            scam_confidence = 0.65
            scam_reason = "Uses administrative keyword tags inside the domain name to deceive users."

        # Detection of copy-paste product images (stock photos reused)
        stock_photo_indicators = re.findall(
            r"(shutterstock|istockphoto|gettyimages|depositphotos|123rf|dreamstime)", html_lower, re.I
        )
        copy_paste_images_detected = len(stock_photo_indicators) > 2

        # Impossible prices detection
        impossible_prices = False
        price_matches = re.findall(r"\$[0-9]+\.[0-9]{2}", html_body or "")
        very_low_prices = [p for p in price_matches if 0 < float(p.replace("$", "")) < 5]
        if len(very_low_prices) > 5:
            impossible_prices = True

        # Compute overall scam probability from all matches
        total_patterns = sum(all_matches.values())
        # Adjust for copy-paste images and impossible prices
        if copy_paste_images_detected:
            total_patterns += 2
        if impossible_prices:
            total_patterns += 3
        if total_patterns > 10:
            scam_probability = 0.9
        elif total_patterns > 5:
            scam_probability = 0.7
        elif total_patterns > 2:
            scam_probability = 0.5
        elif total_patterns > 0:
            scam_probability = 0.3

        return {
            # Original fields (backward compatible)
            "detected_scam_type": detected_scam_type,
            "scam_confidence": scam_confidence,
            "scam_reason": scam_reason,
            # Phase 6 enhanced fields
            "scam_probability": round(scam_probability, 2),
            "detected_patterns": detected_patterns,
            "pattern_match_counts": all_matches,
            "copy_paste_images": copy_paste_images_detected,
            "impossible_prices_detected": impossible_prices,
            "total_scam_signals": total_patterns,
        }
