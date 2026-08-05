"""
PhishGuard AI – Centralized RBAC Role Hierarchy
=================================================
Phase 12.6: Single source of truth for all role hierarchy definitions.

All SOC modules MUST import ROLE_HIERARCHY from here.
No duplicate definitions anywhere else.

Hierarchy includes:
  - SYSTEM (level 6): Automation identity for playbooks/SOAR
  - ADMIN  (level 5): Platform administrators
  - SOC_MANAGER (level 4): SOC shift leads
  - SENIOR_ANALYST (level 3): Experienced analysts
  - THREAT_HUNTER (level 2): Proactive threat hunters
  - ANALYST (level 1): Junior/standard analysts
  - AUDITOR (level 0): Read-only access (most restrictive)
"""

from typing import Dict


ROLE_HIERARCHY: Dict[str, int] = {
    "SYSTEM": 6,          # Automation / SOAR identity (highest)
    "ADMIN": 5,           # Platform administrators
    "SOC_MANAGER": 4,     # SOC shift leads / managers
    "SENIOR_ANALYST": 3,  # Experienced analysts
    "THREAT_HUNTER": 2,   # Proactive threat hunters
    "ANALYST": 1,         # Standard SOC analysts
    "AUDITOR": 0,         # Read-only auditors (most restrictive)
}


def role_has_access(user_role: str, required_role: str) -> bool:
    """
    Check if a user's role level meets or exceeds the required level.

    Args:
        user_role: The role of the user requesting access
        required_role: The minimum role required for access

    Returns:
        True if user_role >= required_role in hierarchy
    """
    user_level = ROLE_HIERARCHY.get(user_role.upper(), -1)
    required_level = ROLE_HIERARCHY.get(required_role.upper(), 99)

    if user_level < 0:
        return False
    if required_role == "SYSTEM":
        # Only SYSTEM itself can act as SYSTEM
        return user_role.upper() == "SYSTEM"

    return user_level >= required_level


def get_role_level(role: str) -> int:
    """Get the numeric level of a role."""
    return ROLE_HIERARCHY.get(role.upper(), -1)


def is_valid_role(role: str) -> bool:
    """Check if a role name is valid."""
    return role.upper() in ROLE_HIERARCHY
