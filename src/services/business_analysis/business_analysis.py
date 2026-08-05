import re
import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


# Social media platform patterns
SOCIAL_MEDIA_PATTERNS: Dict[str, str] = {
    "facebook": r"facebook\.com/[A-Za-z0-9\.]+|fb\.com/[A-Za-z0-9\.]+",
    "instagram": r"instagram\.com/[A-Za-z0-9_\.]+",
    "twitter": r"twitter\.com/[A-Za-z0-9_]+|x\.com/[A-Za-z0-9_]+",
    "linkedin": r"linkedin\.com/(company|in)/[A-Za-z0-9\-]+",
    "youtube": r"youtube\.com/@[A-Za-z0-9_]+|youtube\.com/channel/[A-Za-z0-9\-]+",
    "tiktok": r"tiktok\.com/@[A-Za-z0-9_\.]+",
    "pinterest": r"pinterest\.com/[A-Za-z0-9_]+",
    "github": r"github\.com/[A-Za-z0-9\-]+",
}

# Industry keyword mappings
INDUSTRY_PATTERNS: Dict[str, List[str]] = {
    "E-commerce / Retail": ["shop", "store", "cart", "buy", "product", "order", "checkout", "sale", "price"],
    "Finance / Banking": ["bank", "finance", "investment", "loan", "credit", "insurance", "mortgage"],
    "Technology / SaaS": ["software", "app", "cloud", "api", "platform", "saas", "digital"],
    "Healthcare": ["health", "medical", "clinic", "hospital", "doctor", "patient", "pharmacy"],
    "Education": ["learn", "course", "university", "school", "academy", "training", "education"],
    "Travel / Hospitality": ["travel", "hotel", "flight", "booking", "tour", "vacation", "trip"],
    "Media / Entertainment": ["news", "blog", "magazine", "video", "stream", "entertainment"],
    "Professional Services": ["consulting", "legal", "accounting", "marketing", "agency", "services"],
}


def estimate_company_size(html_body: str, about_page: bool, pages_count: int) -> Dict[str, Any]:
    """Estimate company size from page signals."""
    size_keywords = {
        "enterprise": r"enterprise|fortune 500|global offices|\d+,000\+\s*employees",
        "medium": r"\d{2,3}\s*employees|\d{2,3}\s*staff|our team of|offices in",
        "small": r"small business|startup|founder|我们是一家|boutique",
    }
    for size, pattern in size_keywords.items():
        if re.search(pattern, html_body, re.I):
            return {"size": size, "confidence": 0.7}
    
    # Fallback: estimate from pages
    if about_page and pages_count > 20:
        return {"size": "medium", "confidence": 0.4}
    return {"size": "unknown", "confidence": 0.2}


def estimate_employees(company_size: str) -> Optional[int]:
    """Estimate employee count from company size."""
    estimates = {
        "enterprise": 1000,
        "medium": 100,
        "small": 10,
    }
    return estimates.get(company_size)


class BusinessAnalysisService:
    def analyze_business(self, html_body: str, whois_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Scans DOM text and registry files to extract identity signals
        and compute a Business Transparency Score.

        Enhanced for Phase 6 with social media detection, company size,
        employee estimates, business description, and industry classification.
        """
        html_lower = html_body.lower()
        
        # 1. Company Name detection
        company_name = None
        brand_name = None
        site_name_match = re.search(r'<meta[^>]+property=["\']og:site_name["\'][^>]+content=["\']([^"\']+)["\']', html_body, re.I)
        if site_name_match:
            company_name = site_name_match.group(1)
        
        title_match = re.search(r'<title>([^<]+)</title>', html_body, re.I)
        if title_match:
            title_text = title_match.group(1).split('|')[0].split('-')[0].strip()
            if not company_name:
                company_name = title_text
            brand_name = title_text

        # 2. Address/Contact matching
        email_match = re.search(r'[\w\.-]+@[\w\.-]+\.\w+', html_body)
        phone_match = re.search(r'(\+\d{1,3}[- ]?)?\(?\d{3}\)?[- ]?\d{3}[- ]?\d{4}', html_body)
        address_match = re.search(r'\d+\s+[A-Za-z0-9\s,\.]+ (Street|St|Road|Rd|Avenue|Ave|Drive|Dr|Boulevard|Blvd|Lane|Ln|Way|Court|Ct)', html_body, re.I)

        email = email_match.group(0) if email_match else None
        phone = phone_match.group(0) if phone_match else None
        address = address_match.group(0) if address_match else None

        # 3. GST/VAT tax registration numbers detection
        gst_match = re.search(r'\b\d{2}[A-Z]{5}\d{4}[A-Z]{1}[A-Z\d]{1}[Z]{1}[A-Z\d]{1}\b', html_body)
        vat_match = re.search(r'\b(VAT|Value\s*Added\s*Tax)\s*#?\s*:?\s*([A-Z]{2})?\s*\d{8,12}\b', html_body, re.I)
        
        vat_gst = None
        if gst_match:
            vat_gst = f"GSTIN: {gst_match.group(0)}"
        elif vat_match:
            vat_gst = vat_match.group(0).strip()

        # 4. Legal policies disclosures
        privacy_policy = bool(re.search(r"privacy[\s_\-]?policy", html_body, re.I))
        terms = bool(re.search(r"(terms[\s_\-]of[\s_\-]service|terms[\s_\-]and[\s_\-]conditions|tos)", html_body, re.I))
        refund_policy = bool(re.search(r"refund[\s_\-]?policy", html_body, re.I))
        shipping_policy = bool(re.search(r"(shipping[\s_\-]?policy|delivery[\s_\-]?info)", html_body, re.I))
        cookie_policy = bool(re.search(r"cookie[\s_\-]?policy", html_body, re.I))
        about_page = bool(re.search(r"(about[\s_\-]us|our[\s_\-]story|who[\s_\-]we[\s_\-]are)", html_body, re.I))
        contact_page = bool(re.search(r"(contact[\s_\-]us|contact[\s_\-]page|support@)", html_body, re.I))

        # 5. WHOIS registrations Owner details
        owner_hidden = whois_data.get("privacy_redacted", True)
        
        # 6. Social Media Detection (Module 1 enhancement)
        social_media: Dict[str, Optional[str]] = {}
        for platform, pattern in SOCIAL_MEDIA_PATTERNS.items():
            match = re.search(pattern, html_body, re.I)
            if match:
                social_media[platform] = match.group(0)
        
        # 7. Industry Classification
        industry = "General"
        industry_confidence = 0.3
        for ind, keywords in INDUSTRY_PATTERNS.items():
            match_count = sum(1 for kw in keywords if re.search(rf"\b{kw}\b", html_lower))
            if match_count >= 3:
                industry = ind
                industry_confidence = min(0.9, 0.3 + match_count * 0.1)
                break
        
        # 8. Company Size & Employee Estimates
        est_size = estimate_company_size(html_body, about_page, len(html_body) // 100)
        company_size = est_size["size"]
        estimated_employees = estimate_employees(company_size)
        
        # 9. Business Description (extract from meta description or first paragraph)
        business_description = None
        desc_match = re.search(r'<meta[^>]*name=["\']description["\'][^>]*content=["\']([^"\']+)["\']', html_body, re.I)
        if desc_match:
            business_description = desc_match.group(1).strip()[:300]
        
        # 10. Years in Business (from WHOIS)
        whois_created = whois_data.get("creation_date") or whois_data.get("registration_date")
        years_in_business = None
        if whois_created:
            try:
                from datetime import datetime
                if isinstance(whois_created, str):
                    created_dt = datetime.fromisoformat(whois_created.replace("Z", "+00:00"))
                else:
                    created_dt = whois_created
                years_in_business = (datetime.now() - created_dt).days // 365
            except Exception:
                pass

        # Count estimated pages (links)
        estimated_pages = len(re.findall(r'href=["\']', html_body))

        # Transparency Score Calculation (0-100) - enhanced
        score = 30
        if company_name: score += 8
        if brand_name: score += 2
        if address: score += 10
        if phone: score += 8
        if email: score += 8
        if vat_gst: score += 10
        if not owner_hidden: score += 10
        if privacy_policy and terms: score += 8
        if social_media: score += min(8, len(social_media) * 2)
        if business_description: score += 5
        if years_in_business and years_in_business > 3: score += 5
        elif years_in_business and years_in_business > 0: score += 2
        score = min(100, score)

        return {
            # Original fields (backward compatible)
            "company_name": company_name,
            "business_address": address,
            "phone_number": phone,
            "email": email,
            "vat_gst": vat_gst,
            "owner_hidden": owner_hidden,
            "transparency_score": score,
            "pages": {
                "privacy_policy": privacy_policy,
                "terms": terms,
                "refund_policy": refund_policy,
                "shipping_policy": shipping_policy,
                "cookie_policy": cookie_policy,
                "about_page": about_page,
                "contact_page": contact_page
            },
            # Phase 6 Module 1: Enhanced fields
            "brand_name": brand_name,
            "business_description": business_description,
            "industry": industry,
            "industry_confidence": industry_confidence,
            "company_size": company_size,
            "estimated_employees": estimated_employees,
            "years_in_business": years_in_business,
            "estimated_pages": estimated_pages,
            "social_media": social_media,
            "business_confidence_score": score,
            "verification_status": "verified" if (company_name and address and phone and not owner_hidden) else "partial" if (company_name or address) else "unverified",
        }
