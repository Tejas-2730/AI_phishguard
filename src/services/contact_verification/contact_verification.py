import re
import urllib.parse
import logging
from typing import Any, Dict

logger = logging.getLogger(__name__)

class ContactVerificationService:
    def verify_contacts(
        self,
        email: str | None,
        phone: str | None,
        address: str | None,
        company_exists: bool
    ) -> Dict[str, Any]:
        """
        Validates the legitimacy of communication channels.
        """
        # Determine status labels
        email_status = "Unavailable"
        if email:
            if re.match(r"[^@]+@[^@]+\.[^@]+", email):
                email_status = "Verified" if company_exists else "Likely Fake"
            else:
                email_status = "Likely Fake"

        phone_status = "Unavailable"
        if phone:
            # Check length and digits formatting
            digits = re.sub(r"\D", "", phone)
            if len(digits) >= 7:
                phone_status = "Verified" if company_exists else "Likely Fake"
            else:
                phone_status = "Likely Fake"

        address_status = "Unavailable"
        google_maps_link = None
        if address:
            if len(address) > 10:
                address_status = "Verified" if company_exists else "Likely Fake"
                # Encode address for maps search
                query = urllib.parse.quote(address)
                google_maps_link = f"https://www.google.com/maps/search/?api=1&query={query}"
            else:
                address_status = "Likely Fake"

        # Overall corporate verification label
        if company_exists and email_status == "Verified" and address_status == "Verified":
            registration = "Verified"
        elif company_exists:
            registration = "Verified"
        else:
            registration = "Unavailable"

        return {
            "email_status": email_status,
            "phone_status": phone_status,
            "address_status": address_status,
            "google_maps_link": google_maps_link,
            "business_registration": registration
        }
