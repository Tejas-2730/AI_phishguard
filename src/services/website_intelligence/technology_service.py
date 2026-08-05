from __future__ import annotations

from dataclasses import dataclass, field

from src.services.website_intelligence.http_service import HTTPResult


@dataclass(slots=True)
class TechnologyResult:
    technologies: list[str] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)
    analytics: list[str] = field(default_factory=list)
    cdn: list[str] = field(default_factory=list)
    servers: list[str] = field(default_factory=list)


class TechnologyService:
    def analyze(self, http_result: HTTPResult) -> TechnologyResult:
        headers = {
            str(k).lower(): str(v).lower()
            for k, v in (http_result.response_headers or {}).items()
        }

        body = (http_result.response_text or "").lower()

        technologies = set()
        frameworks = set()
        analytics = set()
        cdn = set()
        servers = set()

        # ==========================
        # FRONTEND FRAMEWORKS
        # ==========================
        if any(x in body for x in [
            "__react",
            "react-dom",
            "reactjs",
            "_reactroot",
        ]):
            frameworks.add("React")

        if any(x in body for x in [
            "__next",
            "_next/static",
            "next/head",
        ]):
            frameworks.add("Next.js")

        if any(x in body for x in [
            "__nuxt",
            "_nuxt",
        ]):
            frameworks.add("Nuxt.js")

        if any(x in body for x in [
            "__vue__",
            "vue.js",
            "vue.runtime",
        ]):
            frameworks.add("Vue.js")

        if any(x in body for x in [
            "ng-version",
            "angular",
        ]):
            frameworks.add("Angular")

        if "svelte" in body:
            frameworks.add("Svelte")

        # ==========================
        # CSS FRAMEWORKS
        # ==========================
        if "bootstrap" in body:
            technologies.add("Bootstrap")

        if "tailwind" in body:
            technologies.add("Tailwind CSS")

        if "bulma" in body:
            technologies.add("Bulma")

        if "foundation.min.css" in body:
            technologies.add("Foundation")

        # ==========================
        # JAVASCRIPT LIBRARIES
        # ==========================
        if "jquery" in body:
            technologies.add("jQuery")

        if "lodash" in body:
            technologies.add("Lodash")

        if "moment.js" in body:
            technologies.add("Moment.js")

        if "axios" in body:
            technologies.add("Axios")

        # ==========================
        # CMS
        # ==========================
        if "wp-content" in body or "wordpress" in body:
            technologies.add("WordPress")

        if "drupal" in body:
            technologies.add("Drupal")

        if "joomla" in body:
            technologies.add("Joomla")

        if "shopify" in body:
            technologies.add("Shopify")

        if "wix" in body:
            technologies.add("Wix")

        # ==========================
        # ANALYTICS
        # ==========================
        if any(x in body for x in [
            "google-analytics",
            "gtag(",
            "analytics.js",
        ]):
            analytics.add("Google Analytics")

        if any(x in body for x in [
            "googletagmanager",
            "gtm.js",
        ]):
            analytics.add("Google Tag Manager")

        if "clarity.ms" in body:
            analytics.add("Microsoft Clarity")

        if "hotjar" in body:
            analytics.add("Hotjar")

        if "mixpanel" in body:
            analytics.add("Mixpanel")

        # ==========================
        # SECURITY
        # ==========================
        if "recaptcha" in body:
            technologies.add("Google reCAPTCHA")

        if "hcaptcha" in body:
            technologies.add("hCaptcha")

        # ==========================
        # CDN
        # ==========================
        server = headers.get("server", "")

        if "cloudflare" in server or "cf-ray" in headers:
            cdn.add("Cloudflare")

        if "akamai" in body or "akamai" in server:
            cdn.add("Akamai")

        if "fastly" in server:
            cdn.add("Fastly")

        if "cloudfront" in server:
            cdn.add("Amazon CloudFront")

        # ==========================
        # SERVER
        # ==========================
        if "nginx" in server:
            servers.add("Nginx")

        if "apache" in server:
            servers.add("Apache")

        if "iis" in server:
            servers.add("Microsoft IIS")

        if "gws" in server:
            servers.add("Google Web Server")

        if "express" in body:
            servers.add("Express.js")

        if "gunicorn" in server:
            servers.add("Gunicorn")

        if "uvicorn" in server:
            servers.add("Uvicorn")
            
        print("=" * 60)
        print("BODY LENGTH:", len(body))
        print("SERVER HEADER:", server)
        print("FRAMEWORKS:", frameworks)
        print("TECHNOLOGIES:", technologies)
        print("CDN:", cdn)
        print("ANALYTICS:", analytics)
        print("SERVERS:", servers)
        print("=" * 60)
        return TechnologyResult(
            technologies=sorted(technologies),
            frameworks=sorted(frameworks),
            analytics=sorted(analytics),
            cdn=sorted(cdn),
            servers=sorted(servers),
        )