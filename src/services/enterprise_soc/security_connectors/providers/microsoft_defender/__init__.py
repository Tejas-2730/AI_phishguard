"""Microsoft Defender security connector provider."""

from src.services.enterprise_soc.security_connectors.providers.microsoft_defender.connector import (
    MicrosoftDefenderConnector,
)
from src.services.enterprise_soc.security_connectors.providers.microsoft_defender.client import (
    DefenderClient,
)

__all__ = [
    "MicrosoftDefenderConnector",
    "DefenderClient",
]
