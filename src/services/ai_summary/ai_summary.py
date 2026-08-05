import re
import logging
from typing import Any, Dict

logger = logging.getLogger(__name__)

class AISummaryService:
    def extract_summary(self, html_body: str, url: str) -> Dict[str, Any]:
        """
        Parses DOM tags to extract site descriptive parameters and compile
        a high-quality executive AI Summary.
        """
        # 1. Extract Title
        title_match = re.search(r"<title>(.*?)</title>", html_body, re.I | re.S)
        title = title_match.group(1).strip() if title_match else "Unknown Title"

        # 2. Extract meta description
        desc_match = re.search(r'<meta[^>]*name=["\']description["\'][^>]*content=["\'](.*?)["\']', html_body, re.I)
        if not desc_match:
            desc_match = re.search(r'<meta[^>]*content=["\'](.*?)["\'][^>]*name=["\']description["\']', html_body, re.I)
        description = desc_match.group(1).strip() if desc_match else "No description meta tag provided."

        # 3. Guess Business Name
        business_name = "Unknown Business"
        # Try to find copyright notice
        copy_match = re.search(r"(?:copyright|©)\s*(?:\d{4}-)?\d{4}\s+([A-Za-z0-9\s,\.\-]+)", html_body, re.I)
        if copy_match:
            business_name = copy_match.group(1).strip()
        else:
            # Fallback to main brand term in title
            parts = re.split(r"\s*[\-\|]\s*", title)
            business_name = parts[0].strip() if parts else title

        # 4. Purpose, Industry, Target Audience
        purpose = "Information and web portal presence."
        industry = "Technology & Information"
        store_type = "Informational"
        products = []
        services = []
        target_audience = "General internet users"

        # Simple classification heuristics
        is_ecommerce = bool(re.search(r"(cart|checkout|buy|shop|add to cart|product|price|shipping|payment)", html_body, re.I))
        is_crypto = bool(re.search(r"(crypto|blockchain|btc|eth|wallet|token|exchange|liquidity)", html_body, re.I))
        is_finance = bool(re.search(r"(bank|loan|investment|credit|finance|deposit|account)", html_body, re.I))

        if is_ecommerce:
            purpose = "Online store selling products directly to users."
            industry = "E-Commerce Retail"
            store_type = "E-Commerce Boutique"
            products = ["General consumer goods"]
            target_audience = "Online shoppers"
        elif is_crypto:
            purpose = "Cryptocurrency token transaction or wallet services."
            industry = "Crypto / DeFi"
            store_type = "Web3 Crypto App"
            services = ["Blockchain asset swaps"]
            target_audience = "Cryptocurrency retail investors"
        elif is_finance:
            purpose = "Commercial banking or financial transaction portal."
            industry = "Banking & Finance"
            store_type = "Financial Portal"
            services = ["Checking accounts and transfers"]
            target_audience = "Banking consumers"

        # Generate Executive Summary Statement
        ai_summary = f"This website ({business_name}) appears to be an {industry.lower()} platform specializing in {purpose.lower()}"
        if is_ecommerce:
            ai_summary = f"This website appears to be an online retailer specializing in commercial merchandise for consumer audiences."

        return {
            "title": title,
            "business_name": business_name,
            "description": description,
            "purpose": purpose,
            "industry": industry,
            "products": products,
            "services": services,
            "target_audience": target_audience,
            "store_type": store_type,
            "ai_summary": ai_summary
        }
