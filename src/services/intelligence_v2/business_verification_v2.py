"""
PhishGuard – Business Verification Engine V2
==============================================
Enhanced business verification with registration detection,
legal pages analysis, and transparency scoring.

Backward compatible: all V1 business fields preserved.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# Social media patterns for business detection
SOCIAL_PATTERNS: Dict[str, str] = {
    "facebook": r"facebook\.com/([A-Za-z0-9\.]+)",
    "instagram": r"instagram\.com/([A-Za-z0-9_\.]+)",
    "twitter": r"twitter\.com/([A-Za-z0-9_]+)|x\.com/([A-Za-z0-9_]+)",
    "linkedin": r"linkedin\.com/(company|in)/([A-Za-z0-9\-]+)",
    "youtube": r"youtube\.com/(@[A-Za-z0-9_]+|channel/[A-Za-z0-9\-]+)",
    "github": r"github\.com/([A-Za-z0-9\-]+)",
}


class BusinessVerificationV2:
    """
    Enhanced business verification collector.

    Analyzes HTML content for business identity, legal pages,
    registration details, and contact information.
    """

    def analyze(
        self,
        html_body: str,
        whois_data: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Analyze HTML content for business signals.

        Args:
            html_body: The HTML body of the page
            whois_data: WHOIS data for the domain

        Returns:
            Dict with business verification intelligence
        """
        t_start = datetime.now(timezone.utc)
        html_lower = html_body.lower() if html_body else ""

        # ── 1. Company Name ─────────────────────────────────────────
        company_name = None
        og_site = re.search(r'<meta[^>]+property=["\']og:site_name["\'][^>]+content=["\']([^"\']+)["\']',
                           html_body, re.I)
        if og_site:
            company_name = og_site.group(1).strip()

        title_match = re.search(r'<title>([^<]+)</title>', html_body, re.I)
        if not company_name and title_match:
            company_name = title_match.group(1).split('|')[0].split('-')[0].strip()

        # ── 2. Contact Information ──────────────────────────────────
        email = None
        email_match = re.search(r'[\w\.-]+@[\w\.-]+\.\w+', html_body)
        if email_match:
            email = email_match.group(0)

        phone = None
        phone_match = re.search(r'(\+\d{1,3}[- ]?)?\(?\d{3}\)?[- ]?\d{3}[- ]?\d{4}', html_body)
        if phone_match:
            phone = phone_match.group(0)

        address = None
        address_match = re.search(
            r'\d+\s+[A-Za-z0-9\s,\."\-]+(Street|St|Road|Rd|Avenue|Ave|Drive|Dr|Boulevard|Blvd|Lane|Ln|Way)',
            html_body, re.I)
        if address_match:
            address = address_match.group(0)

        # Support email
        support_email = None
        support_match = re.search(r'support@[\w\.-]+\.\w+', html_body, re.I)
        if support_match:
            support_email = support_match.group(0)

        # Abuse email
        abuse_email = None
        abuse_match = re.search(r'abuse@[\w\.-]+\.\w+', html_body, re.I)
        if abuse_match:
            abuse_email = abuse_match.group(0)

        # ── 3. Business Registration ────────────────────────────────
        registration_number = None
        reg_match = re.search(
            r'(registration\s*(no|number|#)\s*:?\s*([A-Z0-9\-]+)|'
            r'company\s*registration\s*:?\s*([A-Z0-9\-]+)|'
            r'CRN\s*:?\s*([A-Z0-9\-]+))',
            html_body, re.I)
        if reg_match:
            registration_number = next((g for g in reg_match.groups() if g and len(g) > 3), None)

        # ── 4. VAT/GST ──────────────────────────────────────────────
        vat_gst = None
        gst_match = re.search(r'\b\d{2}[A-Z]{5}\d{4}[A-Z]{1}[A-Z\d]{1}[Z]{1}[A-Z\d]{1}\b', html_body)
        if gst_match:
            vat_gst = f"GSTIN: {gst_match.group(0)}"

        vat_match = re.search(r'(VAT|Value\s*Added\s*Tax)\s*#?\s*:?\s*([A-Z]{2})?\s*\d{8,12}\b', html_body, re.I)
        if not vat_gst and vat_match:
            vat_gst = vat_match.group(0).strip()

        # ── 5. Legal Pages ──────────────────────────────────────────
        legal_pages = {
            "privacy_policy": bool(re.search(r"privacy[\s_\-]?policy", html_body, re.I)),
            "terms_of_service": bool(re.search(r"(terms[\s_\-]of[\s_\-]service|terms[\s_\-]and[\s_\-]conditions|tos)", html_body, re.I)),
            "refund_policy": bool(re.search(r"refund[\s_\-]?policy", html_body, re.I)),
            "return_policy": bool(re.search(r"return[\s_\-]?policy", html_body, re.I)),
            "shipping_policy": bool(re.search(r"(shipping[\s_\-]?policy|delivery[\s_\-]?info)", html_body, re.I)),
            "cookie_policy": bool(re.search(r"cookie[\s_\-]?policy", html_body, re.I)),
            "about_us": bool(re.search(r"(about[\s_\-]us|our[\s_\-]story|who[\s_\-]we[\s_\-]are)", html_body, re.I)),
            "contact_us": bool(re.search(r"(contact[\s_\-]us|contact[\s_\-]page|support@)", html_body, re.I)),
        }

        legal_page_count = sum(1 for v in legal_pages.values() if v)

        # ── 6. Google Maps ──────────────────────────────────────────
        google_maps_link = None
        maps_match = re.search(
            r'(https?://(www\.)?google\.[a-z]+/maps/[^\s"\'<>]+|'
            r'https?://maps\.google\.[a-z]+/[^\s"\'<>]+)',
            html_body, re.I)
        if maps_match:
            google_maps_link = maps_match.group(0)

        # ── 7. Social Media ─────────────────────────────────────────
        social_media: Dict[str, Optional[str]] = {}
        for platform, pattern in SOCIAL_PATTERNS.items():
            match = re.search(pattern, html_body, re.I)
            if match:
                social_media[platform] = match.group(0)

        # ── 8. Business Category ────────────────────────────────────
        industry_keywords: Dict[str, List[str]] = {
            "E-commerce": ["shop", "store", "cart", "checkout", "buy", "product", "order"],
            "Finance": ["bank", "finance", "investment", "loan", "credit", "insurance"],
            "Technology": ["software", "app", "cloud", "api", "platform", "digital", "saas"],
            "Healthcare": ["health", "medical", "clinic", "hospital", "doctor", "patient"],
            "Education": ["learn", "course", "university", "school", "academy", "education"],
            "Travel": ["travel", "hotel", "flight", "booking", "tour", "vacation"],
            "Media": ["news", "blog", "magazine", "video", "stream", "media"],
        }

        category = "General"
        category_confidence = 0.3
        for cat, keywords in industry_keywords.items():
            match_count = sum(1 for kw in keywords if re.search(rf"\b{kw}\b", html_lower))
            if match_count >= 3:
                category = cat
                category_confidence = min(0.9, 0.3 + match_count * 0.1)
                break

        # ── 9. Years in Business ────────────────────────────────────
        years_in_business = None
        whois_created = whois_data.get("creation_date") or whois_data.get("registration_date")
        if whois_created:
            try:
                if isinstance(whois_created, str):
                    from datetime import datetime as dt
                    created_dt = dt.fromisoformat(whois_created.replace("Z", "+00:00"))
                else:
                    created_dt = whois_created
                years_in_business = (datetime.now(timezone.utc) - created_dt).days // 365
            except Exception:
                pass

        # ── 10. Business Transparency Score ─────────────────────────
        score = 30  # base
        if company_name: score += 10
        if email: score += 8
        if phone: score += 8
        if address: score += 10
        if vat_gst: score += 10
        if registration_number: score += 10
        if legal_pages["privacy_policy"]: score += 5
        if legal_pages["terms_of_service"]: score += 5
        if legal_pages["about_us"]: score += 5
        if legal_pages["contact_us"]: score += 5
        if social_media: score += min(8, len(social_media) * 2)
        if google_maps_link: score += 5
        if years_in_business and years_in_business > 3: score += 8
        elif years_in_business and years_in_business > 0: score += 3
        score = min(100, score)

        # ── 11. Verification Status ─────────────────────────────────
        if company_name and address and phone and not whois_data.get("owner_hidden", True):
            verification_status = "verified"
        elif company_name or address or phone:
            verification_status = "partial"
        else:
            verification_status = "unverified"

        t_end = datetime.now(timezone.utc)
        execution_time_ms = round((t_end - t_start).total_seconds() * 1000, 2)

        return {
            # Backward compatible fields
            "company_name": company_name,
            "business_address": address,
            "phone_number": phone,
            "email": email,
            "vat_gst": vat_gst,
            "owner_hidden": whois_data.get("owner_hidden", True),
            "transparency_score": score,

            # V2 Enhanced fields
            "registration_number": registration_number,
            "support_email": support_email,
            "abuse_email": abuse_email,
            "company_website": None,  # Same as current domain
            "google_maps_link": google_maps_link,
            "business_category": category,
            "category_confidence": category_confidence,
            "operating_years": years_in_business,
            "country": whois_data.get("registrant_country"),
            "legal_pages": legal_pages,
            "legal_page_count": legal_page_count,
            "social_media": social_media,
            "social_media_count": len(social_media),
            "verification_status": verification_status,

            # Quality & Confidence
            "business_confidence": score,
            "business_transparency_score": score,

            # Normalized evidence
            "score": score,
            "confidence": score,
            "raw_evidence": {
                "html_length": len(html_body) if html_body else 0,
                "whois_country": whois_data.get("registrant_country"),
            },
            "normalized_evidence": {
                "has_company_name": bool(company_name),
                "has_address": bool(address),
                "has_phone": bool(phone),
                "has_email": bool(email),
                "has_legal_pages": legal_page_count >= 3,
                "has_social_media": len(social_media) > 0,
            },
            "reason": f"Business verification: {verification_status}, transparency: {score}/100",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "business_v2",
            "quality": score,
            "errors": [] if company_name else ["No business name detected"],
            "warnings": [] if score >= 50 else ["Limited business information available"],
            "execution_time_ms": execution_time_ms,
            "success": company_name is not None,
        }
