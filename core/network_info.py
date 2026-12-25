"""Public IP verification service for verifying outbound VPN routing.

Implemented in Milestone 5:
- Queries an explicit HTTPS IP endpoint with strict timeouts and TLS validation.
- Never sends user telemetry or personal identifiers.
"""

from __future__ import annotations

from models.connection import PublicIPInfo


class NetworkInfoService:
    """Checks the machine's visible public IP address over HTTPS."""

    def fetch_public_ip(self, timeout_seconds: float = 5.0) -> PublicIPInfo:
        """Perform an on-demand HTTPS public IP lookup (Milestone 5)."""
        raise NotImplementedError("Public IP checking will be implemented in Milestone 5.")
