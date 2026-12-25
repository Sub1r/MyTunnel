"""Domain models for MyTunnel."""

from models.connection import (
    AppSettings,
    ConnectionState,
    DashboardSnapshot,
    DiagnosticCheck,
    HelperOperationResult,
    HelperOutcome,
    PublicIPInfo,
    TransferStats,
    TunnelProfile,
    format_bytes,
    format_duration,
    format_rate,
)

__all__ = [
    "AppSettings",
    "ConnectionState",
    "DashboardSnapshot",
    "DiagnosticCheck",
    "HelperOperationResult",
    "HelperOutcome",
    "PublicIPInfo",
    "TransferStats",
    "TunnelProfile",
    "format_bytes",
    "format_duration",
    "format_rate",
]
