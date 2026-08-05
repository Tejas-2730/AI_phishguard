import re
import logging
from typing import Any, Dict, List

logger = logging.getLogger(__name__)

# Technology risk scoring - higher = more secure/reliable
TECH_RISK_MAP: Dict[str, int] = {
    # E-commerce
    "Shopify": 95, "WooCommerce": 85, "Magento": 80, "BigCommerce": 85,
    "PrestaShop": 70, "OpenCart": 65, "Wix": 80, "Squarespace": 85,
    # CMS
    "WordPress": 75, "Drupal": 80, "Joomla": 65, "Ghost": 85,
    # Frameworks
    "React": 85, "Next.js": 90, "Angular": 80, "Vue": 85,
    "Svelte": 85, "Nuxt.js": 85, "Gatsby": 80,
    # Backend
    "Django": 85, "Laravel": 75, "Express": 75, "ASP.NET": 80,
    "Ruby on Rails": 80, "Spring": 85, "FastAPI": 90,
    # CDN
    "Cloudflare": 90, "Fastly": 85, "Akamai": 85, "CloudFront": 85,
    # Servers
    "Nginx": 85, "Apache": 75, "Caddy": 85,
    # Payment
    "Stripe": 95, "PayPal": 90, "Braintree": 85, "Square": 85,
    "Razorpay": 80, "Shopify Payments": 90,
}


class TechnologyDetectionService:
    def detect_technology(self, html_body: str, headers: Dict[str, Any]) -> Dict[str, Any]:
        """
        Scans DOM text and HTTP headers to detect frameworks, CDNs, servers,
        payment processors, and generate a technology risk score.
        """
        html_lower = html_body.lower()
        server_header = headers.get("server", "").lower()
        x_powered = headers.get("x-powered-by", "").lower()
        
        frameworks: List[str] = []
        platforms: List[str] = []
        servers: List[str] = []
        cdn: List[str] = []
        analytics: List[str] = []
        languages: List[str] = []
        payment_processors: List[str] = []
        security_tech: List[str] = []
        ecommerce_platforms: List[str] = []
        optimization_tech: List[str] = []

        # ── CDNs ────────────────────────────────────────────────────────
        if "cloudflare" in server_header or "cf-ray" in headers:
            cdn.append("Cloudflare")
        elif "fastly" in server_header:
            cdn.append("Fastly")
        if "akamai" in server_header or "akamai" in html_lower:
            cdn.append("Akamai")
        if "cloudfront" in server_header or "cloudfront" in html_lower:
            cdn.append("CloudFront")

        # ── Web Servers ─────────────────────────────────────────────────
        if "nginx" in server_header:
            servers.append("Nginx")
        elif "apache" in server_header:
            servers.append("Apache")
        elif "iis" in server_header:
            servers.append("Microsoft IIS")
        elif "caddy" in server_header:
            servers.append("Caddy")

        # ── CMS / E-commerce Platforms ─────────────────────────────────
        if "wp-content" in html_lower or "wp-includes" in html_lower or "/wp-json" in html_lower:
            platforms.append("WordPress")
        if "shopify" in html_lower or "cdn.shopify.com" in html_lower or "myshopify.com" in html_lower:
            platforms.append("Shopify")
            ecommerce_platforms.append("Shopify")
        if "woocommerce" in html_lower:
            platforms.append("WooCommerce")
            ecommerce_platforms.append("WooCommerce")
        if "magento" in html_lower or "mage" in html_lower:
            platforms.append("Magento")
            ecommerce_platforms.append("Magento")
        if "bigcommerce" in html_lower:
            platforms.append("BigCommerce")
            ecommerce_platforms.append("BigCommerce")
        if "wix" in html_lower and "wixstatic" in html_lower:
            platforms.append("Wix")
        if "squarespace" in html_lower:
            platforms.append("Squarespace")
        if "prestashop" in html_lower:
            platforms.append("PrestaShop")
        if "opencart" in html_lower:
            platforms.append("OpenCart")

        # ── Frontend Frameworks ─────────────────────────────────────────
        if "react" in html_lower and ("reactroot" in html_lower or "__react" in html_lower):
            frameworks.append("React")
        if "angular" in html_lower and ("ng-version" in html_lower or "ngapp" in html_lower):
            frameworks.append("Angular")
        if "vue" in html_lower and ("__vue__" in html_lower or "v-app" in html_lower):
            frameworks.append("Vue")
        if "next.js" in html_lower or "__next" in html_lower or "nextjs" in html_lower:
            frameworks.append("Next.js")
        if "svelte" in html_lower:
            frameworks.append("Svelte")
        if "nuxt" in html_lower:
            frameworks.append("Nuxt.js")
        if "gatsby" in html_lower:
            frameworks.append("Gatsby")

        # ── Payment Processors ──────────────────────────────────────────
        if "stripe" in html_lower or "pk_live" in html_lower or "stripe.com" in html_lower:
            payment_processors.append("Stripe")
        if "paypal" in html_lower or "paypal.com" in html_lower:
            payment_processors.append("PayPal")
        if "braintree" in html_lower:
            payment_processors.append("Braintree")
        if "razorpay" in html_lower:
            payment_processors.append("Razorpay")
        if "squareup" in html_lower or "square.com" in html_lower:
            payment_processors.append("Square")
        if "googlepay" in html_lower or "google-pay" in html_lower:
            payment_processors.append("Google Pay")
        if "apple-pay" in html_lower or "applepay" in html_lower:
            payment_processors.append("Apple Pay")

        # ── Languages & Backend Frameworks ─────────────────────────────
        if "php" in x_powered or ".php" in html_lower:
            languages.append("PHP")
            if "laravel" in x_powered or "laravel_session" in html_lower:
                frameworks.append("Laravel")
        if "django" in html_lower or "csrftoken" in html_lower:
            frameworks.append("Django")
            languages.append("Python")
        if "asp.net" in x_powered or "aspnet" in html_lower:
            frameworks.append("ASP.NET")
            languages.append("C#")
        if "express" in x_powered:
            frameworks.append("Express")
            languages.append("Node.js")
        if "ruby" in x_powered or "rails" in html_lower:
            frameworks.append("Ruby on Rails")
            languages.append("Ruby")
        if "spring" in html_lower or "springboot" in html_lower:
            frameworks.append("Spring")
            languages.append("Java")

        # ── Analytics ───────────────────────────────────────────────────
        if "google-analytics.com" in html_lower or "googletagmanager.com" in html_lower:
            analytics.append("Google Analytics")
        if "mixpanel" in html_lower:
            analytics.append("Mixpanel")
        if "hotjar" in html_lower:
            analytics.append("Hotjar")
        if "facebook.com/tr" in html_lower or "fbq(" in html_lower:
            analytics.append("Facebook Pixel")
        if "amplitude" in html_lower:
            analytics.append("Amplitude")
        if "segment" in html_lower:
            analytics.append("Segment")
        if "clarity" in html_lower:
            analytics.append("Microsoft Clarity")

        # ── Security Technology ─────────────────────────────────────────
        if "hsts" in headers or "strict-transport-security" in headers:
            security_tech.append("HSTS")
        if "content-security-policy" in headers:
            security_tech.append("CSP")
        if "x-frame-options" in headers:
            security_tech.append("X-Frame-Options")
        if "x-content-type-options" in headers:
            security_tech.append("X-Content-Type-Options")

        # ── Optimization / Performance ──────────────────────────────────
        if "pagespeed" in html_lower or "mod_pagespeed" in html_lower:
            optimization_tech.append("PageSpeed")
        if "lazysizes" in html_lower or "loading=" in html_lower and "lazy" in html_lower:
            optimization_tech.append("Lazy Loading")
        if "webp" in html_lower:
            optimization_tech.append("WebP")

        # ── Compute Technology Risk Score ───────────────────────────────
        all_tech = frameworks + platforms + servers + cdn + payment_processors + analytics
        tech_scores = [TECH_RISK_MAP.get(t, 50) for t in all_tech]
        tech_risk_score = int(sum(tech_scores) / max(len(tech_scores), 1)) if tech_scores else 60
        
        # Penalize for missing security headers
        sec_penalty = 0
        if "HSTS" not in security_tech:
            sec_penalty += 5
        if "CSP" not in security_tech:
            sec_penalty += 5
        if "X-Frame-Options" not in security_tech:
            sec_penalty += 3
        tech_risk_score = max(0, min(100, tech_risk_score - sec_penalty))
        
        technology_confidence = "high" if len(all_tech) >= 3 else ("medium" if len(all_tech) >= 1 else "low")

        return {
            # Original fields (backward compatible)
            "frameworks": list(set(frameworks)) or ["Plain HTML"],
            "platforms": list(set(platforms)) or ["Custom CMS"],
            "servers": list(set(servers)) or ["Unknown"],
            "cdn": list(set(cdn)) or ["None"],
            "analytics": list(set(analytics)) or ["None"],
            "languages": list(set(languages)) or ["JavaScript"],
            # Phase 6 Module 4: Enhanced fields
            "payment_processors": list(set(payment_processors)),
            "security_technology": list(set(security_tech)),
            "ecommerce_platforms": list(set(ecommerce_platforms)),
            "optimization_technology": list(set(optimization_tech)),
            "tech_risk_score": tech_risk_score,
            "technology_confidence": technology_confidence,
            "detected_count": len(all_tech),
        }
