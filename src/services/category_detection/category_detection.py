import re
import logging
from enum import Enum
from typing import Any, Dict, List, Set

logger = logging.getLogger(__name__)


class WebsiteCategory(str, Enum):
    SEARCH_ENGINE = "Search Engine"
    STREAMING = "Streaming / Video"
    GOVERNMENT = "Government"
    EDUCATION = "Education / University"
    NEWS = "News / Media"
    BANK = "Bank / Financial"
    PAYMENT_GATEWAY = "Payment Gateway"
    E_COMMERCE = "E-commerce"
    MARKETPLACE = "Marketplace"
    CLOUD_PROVIDER = "Cloud Provider"
    SOCIAL_MEDIA = "Social Media"
    DEVELOPER_PLATFORM = "Developer Platform"
    SAAS = "SaaS / Software"
    HEALTHCARE = "Healthcare"
    TRAVEL = "Travel / Hospitality"
    BLOG = "Blog / Content"
    FORUM = "Forum / Community"
    CRYPTO = "Crypto / Blockchain"
    GAMING = "Gaming"
    AI = "AI / ML Platform"
    GENERAL = "General / Unknown"


class CategoryDetectionService:
    """Detects website category from domain name and page content."""

    # Domain-level keyword patterns (checked first, higher confidence)
    DOMAIN_CATEGORIES: Dict[WebsiteCategory, List[str]] = {
        WebsiteCategory.SEARCH_ENGINE: [
            r"google\.", r"bing\.", r"baidu\.", r"yahoo\.", r"duckduckgo\.",
            r"yandex\.", r"search\.",
        ],
        WebsiteCategory.STREAMING: [
            r"youtube\.", r"netflix\.", r"hulu\.", r"disney\+?\.", r"twitch\.",
            r"vimeo\.", r"dailymotion\.", r"crunchyroll\.", r"spotify\.",
            r"soundcloud\.", r"tidal\.", r"peacock\.",
        ],
        WebsiteCategory.SOCIAL_MEDIA: [
            r"facebook\.", r"instagram\.", r"twitter\.", r"x\.com",
            r"linkedin\.", r"tiktok\.", r"snapchat\.", r"pinterest\.",
            r"reddit\.", r"threads\.", r"telegram\.", r"whatsapp\.",
            r"discord\.", r"slack\.", r"medium\.",
        ],
        WebsiteCategory.DEVELOPER_PLATFORM: [
            r"github\.", r"gitlab\.", r"bitbucket\.", r"stackoverflow\.",
            r"npmjs\.", r"pypi\.", r"docker\.", r"kubernetes\.",
            r"dev\.", r"coder\.", r"replit\.",
        ],
        WebsiteCategory.CLOUD_PROVIDER: [
            r"aws\.", r"amazonaws\.", r"cloudflare\.", r"azure\.",
            r"googlecloud\.", r"heroku\.", r"digitalocean\.", r"vercel\.",
            r"netlify\.", r"render\.", r"fly\.io", r"railway\.app",
        ],
        WebsiteCategory.PAYMENT_GATEWAY: [
            r"stripe\.", r"paypal\.", r"square\.", r"razorpay\.", r"venmo\.",
            r"2checkout\.", r"worldpay\.", r"adyen\.", r"braintree\.",
            r"authorize\.", r"klarna\.", r"afterpay\.",
        ],
        WebsiteCategory.GOVERNMENT: [
            r"\.gov", r"\.mil", r"\.govt", r"usa\.", r"whitehouse\.",
        ],
        WebsiteCategory.EDUCATION: [
            r"\.edu", r"university\.", r"college\.", r"\.ac\.",
        ],
        WebsiteCategory.NEWS: [
            r"cnn\.", r"bbc\.", r"nytimes\.", r"washingtonpost\.", r"theguardian\.",
            r"bloomberg\.", r"reuters\.", r"forbes\.", r"news", r"timesof",
        ],
        WebsiteCategory.HEALTHCARE: [
            r"webmd\.", r"mayoclinic\.", r"healthline\.", r"clevelandclinic\.",
            r"nhs\.", r"who\.int", r"cdc\.", r"nih\.gov",
        ],
        WebsiteCategory.CRYPTO: [
            r"coinbase\.", r"binance\.", r"ethereum\.", r"blockchain\.",
            r"coinmarketcap\.", r"coingecko\.", r"crypto",
        ],
        WebsiteCategory.GAMING: [
            r"steam\.", r"epicgames\.", r"xbox\.", r"playstation\.",
            r"nintendo\.", r"roblox\.", r"minecraft\.",
        ],
        WebsiteCategory.BANK: [
            r"chase\.", r"bankofamerica\.", r"wellsfargo\.", r"citi\.",
            r"capitalone\.", r"amex\.", r"discover\.", r"barclays\.",
            r"hsbc\.", r"ing\.", r"santander\.", r"bank",
        ],
    }

    # Content-level patterns (lower confidence, checked second)
    CONTENT_CATEGORIES: Dict[WebsiteCategory, List[str]] = {
        WebsiteCategory.E_COMMERCE: [
            r"\b(shop|store|cart|checkout|buy now|add to cart|shopping cart)\b",
            r"\b(product|item|order|purchase|bestseller|sale|discount)\b",
        ],
        WebsiteCategory.STREAMING: [
            r"\b(watch|stream|video|movie|tv show|episode|playlist|subscribe)\b",
        ],
        WebsiteCategory.NEWS: [
            r"\b(breaking news|headline|article|journalist|edition|subscribe|newsletter)\b",
        ],
        WebsiteCategory.SAAS: [
            r"\b(sign up free|start free trial|pricing|plans|dashboard|login|get started)\b",
            r"\b(api|integration|features|enterprise|team|workspace)\b",
        ],
        WebsiteCategory.HEALTHCARE: [
            r"\b(patient|doctor|clinic|hospital|appointment|symptom|diagnosis|treatment)\b",
            r"\b(health insurance|medical|pharmacy|prescription)\b",
        ],
        WebsiteCategory.TRAVEL: [
            r"\b(book now|hotel|flight|rental|vacation|destination|travel|trip)\b",
        ],
        WebsiteCategory.BLOG: [
            r"\b(blog|post|article|comment|subscribe|read more|category)\b",
        ],
        WebsiteCategory.FORUM: [
            r"\b(forum|thread|discuss|topic|reply|member|community|board)\b",
        ],
        WebsiteCategory.GOVERNMENT: [
            r"\b(official website|government|agency|department|public service)\b",
        ],
        WebsiteCategory.EDUCATION: [
            r"\b(course|learn|class|lesson|tutorial|student|teacher|academy)\b",
        ],
        WebsiteCategory.BANK: [
            r"\b(online banking|account|deposit|loan|mortgage|credit card|interest rate)\b",
        ],
        WebsiteCategory.PAYMENT_GATEWAY: [
            r"\b(payment|checkout|merchant|gateway|transaction|processing|pos)\b",
        ],
    }

    # Which categories are expected to sell products (e-commerce-like)
    SHOPPING_CATEGORIES: Set[str] = {
        WebsiteCategory.E_COMMERCE.value,
        WebsiteCategory.MARKETPLACE.value,
    }

    # Which categories should have refund/return/shipping policies
    REFUND_CATEGORIES: Set[str] = {
        WebsiteCategory.E_COMMERCE.value,
        WebsiteCategory.MARKETPLACE.value,
        WebsiteCategory.TRAVEL.value,
        WebsiteCategory.GAMING.value,
    }

    # Categories where business verification is expected
    BUSINESS_VERIFICATION_CATEGORIES: Set[str] = {
        WebsiteCategory.BANK.value,
        WebsiteCategory.PAYMENT_GATEWAY.value,
        WebsiteCategory.HEALTHCARE.value,
        WebsiteCategory.GOVERNMENT.value,
        WebsiteCategory.E_COMMERCE.value,
        WebsiteCategory.CLOUD_PROVIDER.value,
        WebsiteCategory.SAAS.value,
    }

    # Categories where heavy tracking is expected (reduced privacy penalty)
    TRACKING_TOLERANT_CATEGORIES: Set[str] = {
        WebsiteCategory.SOCIAL_MEDIA.value,
        WebsiteCategory.NEWS.value,
        WebsiteCategory.STREAMING.value,
        WebsiteCategory.SEARCH_ENGINE.value,
        WebsiteCategory.BLOG.value,
    }

    # Categories where WHOIS privacy/redaction is normal
    WHOIS_PRIVACY_NORMAL_CATEGORIES: Set[str] = {
        WebsiteCategory.SEARCH_ENGINE.value,
        WebsiteCategory.STREAMING.value,
        WebsiteCategory.SOCIAL_MEDIA.value,
        WebsiteCategory.DEVELOPER_PLATFORM.value,
        WebsiteCategory.CLOUD_PROVIDER.value,
        WebsiteCategory.NEWS.value,
        WebsiteCategory.BANK.value,
        WebsiteCategory.PAYMENT_GATEWAY.value,
    }

    def detect_category(self, domain: str, html_body: str) -> Dict[str, Any]:
        """
        Detect website category from domain and content.

        Returns dict with:
          - primary_category: str (name of detected category)
          - confidence: str (high / medium / low)
          - confidence_score: float (0.0–1.0)
          - all_categories: list of {category, confidence}
          - is_ecommerce_like: bool (whether shopping rules apply)
          - is_checkout_expected: bool (whether checkout pages are expected)
          - refund_policy_expected: bool
          - business_verification_expected: bool
          - tracking_tolerant: bool
          - whois_privacy_normal: bool
          - category_rules: dict of applicability flags
        """
        domain_lower = domain.lower()
        html_lower = html_body.lower()

        detected_categories: List[Dict[str, Any]] = []

        # 1. Check domain-level patterns (higher confidence)
        for category, patterns in self.DOMAIN_CATEGORIES.items():
            for pattern in patterns:
                if re.search(pattern, domain_lower, re.I):
                    detected_categories.append({
                        "category": category.value,
                        "confidence": 0.9,
                        "source": "domain",
                    })
                    break

        # 2. Check content-level patterns (lower confidence)
        if not detected_categories:
            for category, patterns in self.CONTENT_CATEGORIES.items():
                match_count = sum(
                    1 for p in patterns if re.search(p, html_lower, re.I)
                )
                if match_count >= 2:
                    confidence = min(0.8, 0.4 + match_count * 0.1)
                    detected_categories.append({
                        "category": category.value,
                        "confidence": round(confidence, 2),
                        "source": "content",
                    })

        # 3. Fallback
        if not detected_categories:
            primary = WebsiteCategory.GENERAL.value
            conf_score = 0.5
        else:
            # Pick highest confidence
            detected_categories.sort(key=lambda c: c["confidence"], reverse=True)
            primary = detected_categories[0]["category"]
            conf_score = detected_categories[0]["confidence"]

        # ── Compute applicability flags ──────────────────────────────
        primary_val = primary

        is_ecommerce_like = primary_val in self.SHOPPING_CATEGORIES
        refund_expected = primary_val in self.REFUND_CATEGORIES
        biz_verification_expected = primary_val in self.BUSINESS_VERIFICATION_CATEGORIES
        tracking_tolerant = primary_val in self.TRACKING_TOLERANT_CATEGORIES
        whois_privacy_normal = primary_val in self.WHOIS_PRIVACY_NORMAL_CATEGORIES

        # Checkout is expected for e-commerce, marketplace, travel, gaming
        checkout_expected = is_ecommerce_like or primary_val in {
            WebsiteCategory.TRAVEL.value, WebsiteCategory.GAMING.value,
        }

        return {
            "primary_category": primary_val,
            "confidence": "high" if conf_score >= 0.8 else ("medium" if conf_score >= 0.5 else "low"),
            "confidence_score": conf_score,
            "all_categories": detected_categories,
            "is_ecommerce_like": is_ecommerce_like,
            "is_checkout_expected": checkout_expected,
            "refund_policy_expected": refund_expected,
            "business_verification_expected": biz_verification_expected,
            "tracking_tolerant": tracking_tolerant,
            "whois_privacy_normal": whois_privacy_normal,
            "category_rules": {
                "apply_shopping_penalties": is_ecommerce_like,
                "apply_refund_penalties": refund_expected,
                "apply_business_verification_penalties": biz_verification_expected,
                "reduce_privacy_tracking_penalties": tracking_tolerant,
                "reduce_whois_privacy_penalties": whois_privacy_normal,
                "apply_checkout_penalties": checkout_expected,
            },
        }
