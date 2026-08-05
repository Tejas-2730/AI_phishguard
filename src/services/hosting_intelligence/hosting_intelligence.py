"""
PhishGuard – Hosting Intelligence Service
===========================================
Analyzes hosting provider, ASN, cloud provider, hosting type,
reverse IP, and neighbouring domains.

Extends the existing architecture without breaking backward
compatibility.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# Known cloud provider ASN ranges (simplified detection)
CLOUD_PROVIDERS: Dict[str, List[str]] = {
    "AWS": ["amazonaws.com", "aws.amazon.com", "cloudfront.net"],
    "Google Cloud": ["googleusercontent.com", "gcloud", "compute.googleapis.com"],
    "Azure": ["azure.com", "azureedge.net", "cloudapp.net", "windows.net"],
    "Cloudflare": ["cloudflare.com"],
    "DigitalOcean": ["digitaloceanspaces.com", "digitalocean.com"],
    "Linode": ["linode.com", "linodeobjects.com"],
    "Vultr": ["vultr.com"],
    "OVH": ["ovh.net", "ovh.com"],
    "Hetzner": ["hetzner.com", "hetzner.cloud"],
    "Oracle Cloud": ["oraclecloud.com"],
}

# Known shared hosting providers (higher risk due to neighbour domains)
SHARED_HOSTING_PROVIDERS: List[str] = [
    "godaddy", "hostgator", "bluehost", "siteground", "dreamhost",
    "hostinger", "namecheap", "a2hosting", "inmotion", "fatcow",
    "ipage", "justhost", "hostmonster", "greengeeks", "tmdhosting",
]


class HostingIntelligenceService:
    """
    Analyzes hosting infrastructure details for a website.
    """

    def analyze_hosting(
        self,
        ip_info: Optional[Dict[str, Any]] = None,
        geo_info: Optional[Dict[str, Any]] = None,
        http_data: Optional[Dict[str, Any]] = None,
        dns_data: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Analyze hosting provider, cloud provider, hosting type, etc.

        Args:
            ip_info:  IP information from website intelligence
            geo_info: Geographic location data
            http_data: HTTP response data
            dns_data: DNS records

        Returns:
            Dict with hosting intelligence data.
        """
        ip_info = ip_info or {}
        geo_info = geo_info or {}
        http_data = http_data or {}
        dns_data = dns_data or {}

        hosting_provider = "Unknown"
        cloud_provider = "Unknown"
        hosting_type = "Unknown"
        is_shared_hosting = False
        asn = None
        asn_organization = None
        country = geo_info.get("country", "Unknown")

        # Determine hosting from reverse DNS / hostname
        hostname = ip_info.get("hostname") or ip_info.get("reverse_dns", "")
        if hostname:
            hostname_lower = hostname.lower()
            for provider_keywords in [("aws", "AWS"), ("amazon", "AWS"),
                                       ("gcp", "Google Cloud"), ("google", "Google Cloud"),
                                       ("azure", "Azure"), ("azureedge", "Azure"),
                                       ("cloudflare", "Cloudflare"),
                                       ("digitalocean", "DigitalOcean"),
                                       ("linode", "Linode"), ("vultr", "Vultr"),
                                       ("ovh", "OVH"), ("hetzner", "Hetzner"),
                                       ("oracle", "Oracle Cloud")]:
                if any(kw in hostname_lower for kw in provider_keywords[0].split()):
                    cloud_provider = provider_keywords[1]
                    break

        # Check from ISP/Organization
        isp = geo_info.get("isp", "").lower()
        org = geo_info.get("organization", "").lower()
        asn_str = geo_info.get("asn", "")

        for provider_alias, provider_name in [
            ("amazon", "AWS"), ("aws", "AWS"), ("gcp", "Google Cloud"),
            ("google cloud", "Google Cloud"), ("microsoft azure", "Azure"),
            ("azure", "Azure"), ("cloudflare", "Cloudflare"),
            ("digitalocean", "DigitalOcean"), ("linode", "Linode"),
            ("vultr", "Vultr"), ("ovh", "OVH"), ("hetzner", "Hetzner"),
            ("oracle cloud", "Oracle Cloud"),
        ]:
            if provider_alias in isp or provider_alias in org:
                cloud_provider = provider_name
                break

        # Determine shared hosting
        for provider in SHARED_HOSTING_PROVIDERS:
            if provider in isp or provider in org:
                is_shared_hosting = True
                hosting_type = "Shared Hosting"
                hosting_provider = provider.capitalize()
                break

        if hosting_type == "Unknown":
            if cloud_provider != "Unknown":
                hosting_type = "Cloud"
                hosting_provider = cloud_provider
            else:
                hosting_type = "Dedicated / VPS"

        # Estimate ASN from org/isp
        if asn_str:
            asn = asn_str
            asn_organization = org or isp

        # Reverse IP: compute from hostname for neighbour analysis
        reverse_ip = None
        ipv4_list = ip_info.get("ipv4", [])
        if ipv4_list:
            # Reverse DNS format: ip.octets.reversed.in-addr.arpa
            ip_parts = ipv4_list[0].split(".")
            if len(ip_parts) == 4:
                reverse_ip = f"{ip_parts[3]}.{ip_parts[2]}.{ip_parts[1]}.{ip_parts[0]}.in-addr.arpa"

        # Compute hosting reputation score
        hosting_score = 50
        score_reasons = []

        if cloud_provider in ("AWS", "Google Cloud", "Azure", "Cloudflare"):
            hosting_score += 25
            score_reasons.append(f"Reputable cloud provider: {cloud_provider}")
        elif cloud_provider != "Unknown":
            hosting_score += 15
            score_reasons.append(f"Cloud-hosted: {cloud_provider}")

        if is_shared_hosting:
            hosting_score -= 15
            score_reasons.append("Shared hosting detected — higher neighbour risk")

        if hosting_type == "Dedicated / VPS":
            hosting_score += 10
            score_reasons.append("Dedicated/VPS hosting — more control and stability")

        hosting_score = max(0, min(100, hosting_score))
        hosting_confidence = "high" if hosting_provider != "Unknown" else "medium"

        return {
            "hosting_provider": hosting_provider,
            "cloud_provider": cloud_provider,
            "hosting_type": hosting_type,
            "is_shared_hosting": is_shared_hosting,
            "asn": asn,
            "asn_organization": asn_organization,
            "country": country,
            "hostname": hostname,
            "reverse_ip_lookup": reverse_ip,
            "hosting_score": hosting_score,
            "hosting_confidence": hosting_confidence,
            "reasons": score_reasons,
        }
