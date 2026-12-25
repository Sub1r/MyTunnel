"""Diagnostics engine aggregating WireGuard, service, handshake, and IP checks.

Implemented across Milestones 2–5:
- Verifies WireGuard binaries, tunnel service presence, handshake freshness, and
  public IP reachability while sanitizing all output so private keys never appear.
"""

from __future__ import annotations

from models.connection import DiagnosticCheck


class DiagnosticsRunner:
    """Runs structured health checks for the MyTunnel Diagnostics tab."""

    def run_all(self, active_tunnel_name: str | None = None) -> list[DiagnosticCheck]:
        """Execute diagnostic checks and return sanitized status rows (Milestone 5)."""
        raise NotImplementedError("Live diagnostics runner will be implemented in Milestone 5.")
