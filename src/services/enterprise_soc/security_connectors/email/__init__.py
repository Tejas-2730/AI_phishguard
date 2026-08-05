"""Email security connectors: Microsoft 365, Google Workspace."""

from src.services.enterprise_soc.security_connectors.email.microsoft365_connector import (
    Microsoft365Connector,
)
from src.services.enterprise_soc.security_connectors.email.google_workspace_connector import (
    GoogleWorkspaceConnector,
)

__all__ = ["Microsoft365Connector", "GoogleWorkspaceConnector"]
