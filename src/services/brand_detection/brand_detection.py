import logging
from typing import Any, Dict

logger = logging.getLogger(__name__)

class BrandImpersonationService:
    def detect_impersonation(self, domain: str) -> Dict[str, Any]:
        """
        Compares input domain against top brand names to check for typosquatting / spoofing.
        """
        domain_lower = domain.lower()
        target_brands = ["paypal", "amazon", "google", "microsoft", "netflix", "apple", "github", "stripe"]

        # Simple Levenshtein distance implementation
        def levenshtein_distance(s1: str, s2: str) -> int:
            if len(s1) < len(s2):
                return levenshtein_distance(s2, s1)
            if len(s2) == 0:
                return len(s1)
            
            previous_row = range(len(s2) + 1)
            for i, c1 in enumerate(s1):
                current_row = [i + 1]
                for j, c2 in enumerate(s2):
                    insertions = previous_row[j + 1] + 1
                    deletions = current_row[j] + 1
                    substitutions = previous_row[j] + (0 if c1 == c2 else 1)
                    current_row.append(min(insertions, deletions, substitutions))
                previous_row = current_row
            return previous_row[-1]

        # Strips TLD for simple brand core match
        from urllib.parse import urlparse
        hostname = urlparse(domain_lower).hostname or domain_lower
        if hostname.startswith("www."):
            hostname = hostname[4:]

        parts = [p for p in hostname.split(".") if p]
        if len(parts) <= 1:
            reg_domain = hostname
            core_domain = hostname
        else:
            reg_domain = ".".join(parts[-2:])
            core_domain = parts[-2]

        for brand in target_brands:
            # If the exact brand is present inside the core domain but the domain doesn't end in the official domain (e.g. paypal-login.xyz)
            if brand in core_domain and reg_domain != f"{brand}.com" and reg_domain != f"{brand}.org":
                similarity_percent = 90
                return {
                    "impersonation_detected": True,
                    "target_brand": brand.capitalize(),
                    "similarity_percent": similarity_percent,
                    "reason": f"Domain '{domain}' contains protected brand term '{brand}' but resolves on a non-official host."
                }
            
            # Check Levenshtein distance
            dist = levenshtein_distance(core_domain, brand)
            max_len = max(len(core_domain), len(brand))
            sim = round((1 - (dist / max_len)) * 100) if max_len > 0 else 0

            # If similarity is very high but not exact (e.g. goog1e.com)
            if 70 <= sim < 100:
                if reg_domain == f"{brand}.com" or reg_domain == f"{brand}.org":
                    continue
                return {
                    "impersonation_detected": True,
                    "target_brand": brand.capitalize(),
                    "similarity_percent": sim,
                    "reason": f"Domain '{domain}' has high typosquatting similarity ({sim}%) to brand '{brand}'."
                }

        return {
            "impersonation_detected": False,
            "target_brand": "None",
            "similarity_percent": 0,
            "reason": "Clean domain structure; no brand typosquatting anomalies identified."
        }
