"""
PhishGuard AI – Threat Intelligence Connectors
================================================
Phase 11: Real threat intelligence feed connectors.

Connectors:
  - AbuseCH: Abuse.ch SSL Blacklist / ThreatFox / URLhaus feeds
  - URLhaus: Malicious URL feed
  - MalwareBazaar: Malware hash feed
  - OpenPhish: Phishing URL feed
  - PhishTank: Phishing URL feed
  - OTX: AlienVault Open Threat Exchange

Each connector implements the ConnectorBase interface with:
  - fetch(): Retrieve latest IOCs
  - parse(): Convert feed data to standardized IOC format
  - ingest(): Store parsed IOCs via the EventBus + IOCRepo
"""

from src.services.enterprise_soc.connectors.base import ConnectorBase, IOCFeedEntry
from src.services.enterprise_soc.connectors.abuse_ch import AbuseCHConnector
from src.services.enterprise_soc.connectors.urlhaus import URLhausConnector
from src.services.enterprise_soc.connectors.malwarebazaar import MalwareBazaarConnector
from src.services.enterprise_soc.connectors.openphish import OpenPhishConnector
from src.services.enterprise_soc.connectors.phishtank import PhishTankConnector
from src.services.enterprise_soc.connectors.otx import OTXConnector

__all__ = [
    "ConnectorBase", "IOCFeedEntry",
    "AbuseCHConnector", "URLhausConnector", "MalwareBazaarConnector",
    "OpenPhishConnector", "PhishTankConnector", "OTXConnector",
]
