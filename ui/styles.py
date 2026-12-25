"""Dark cybersecurity theme palette and QSS stylesheet for MyTunnel."""

from __future__ import annotations

PALETTE = {
    "bg_window": "#090D16",
    "bg_sidebar": "#0D1320",
    "bg_card": "#111827",
    "bg_card_alt": "#151E30",
    "bg_input": "#0B111E",
    "border": "#1E293B",
    "border_subtle": "#273549",
    "text_primary": "#F1F5F9",
    "text_secondary": "#94A3B8",
    "text_muted": "#64748B",
    "accent_cyan": "#06B6D4",
    "accent_cyan_hover": "#22D3EE",
    "accent_cyan_soft": "rgba(6, 182, 212, 0.14)",
    "status_green": "#10B981",
    "status_green_soft": "rgba(16, 185, 129, 0.16)",
    "status_amber": "#F59E0B",
    "status_amber_soft": "rgba(245, 158, 11, 0.16)",
    "status_red": "#EF4444",
    "status_red_soft": "rgba(239, 68, 68, 0.16)",
}


def build_stylesheet() -> str:
    """Return the complete Qt Style Sheet (QSS) for the MyTunnel dark theme."""
    p = PALETTE
    return f"""
    QMainWindow, QWidget#MainContainer {{
        background-color: {p["bg_window"]};
        color: {p["text_primary"]};
        font-family: "Segoe UI", "Inter", sans-serif;
        font-size: 13px;
    }}

    QFrame#Sidebar {{
        background-color: {p["bg_sidebar"]};
        border-right: 1px solid {p["border"]};
    }}

    QLabel#BrandTitle {{
        font-size: 18px;
        font-weight: 700;
        color: {p["text_primary"]};
        letter-spacing: 0.3px;
    }}

    QLabel#BrandSubtitle {{
        font-size: 11px;
        color: {p["accent_cyan_hover"]};
        font-weight: 600;
        letter-spacing: 0.8px;
    }}

    QPushButton[nav="true"] {{
        background-color: transparent;
        color: {p["text_secondary"]};
        border: 1px solid transparent;
        border-radius: 8px;
        padding: 10px 14px;
        text-align: left;
        font-weight: 600;
        font-size: 13px;
    }}

    QPushButton[nav="true"]:hover {{
        background-color: {p["bg_card_alt"]};
        color: {p["text_primary"]};
    }}

    QPushButton[nav="true"]:checked {{
        background-color: {p["accent_cyan_soft"]};
        border: 1px solid rgba(34, 211, 238, 0.35);
        color: {p["accent_cyan_hover"]};
    }}

    QFrame[card="true"] {{
        background-color: {p["bg_card"]};
        border: 1px solid {p["border"]};
        border-radius: 12px;
    }}

    QFrame#HeroCard {{
        background-color: {p["bg_card_alt"]};
        border: 1px solid {p["border_subtle"]};
        border-radius: 14px;
    }}

    QFrame#DevBanner {{
        background-color: {p["status_amber_soft"]};
        border: 1px solid rgba(245, 158, 11, 0.45);
        border-radius: 8px;
    }}

    QLabel[role="card-title"] {{
        font-size: 13px;
        font-weight: 700;
        color: {p["text_secondary"]};
        letter-spacing: 0.4px;
    }}

    QLabel[role="metric-value"] {{
        font-size: 20px;
        font-weight: 700;
        color: {p["text_primary"]};
        font-family: "Cascadia Code", "Consolas", monospace;
    }}

    QLabel[role="mono-value"] {{
        font-family: "Cascadia Code", "Consolas", monospace;
        font-size: 12px;
        color: {p["text_primary"]};
    }}

    QLabel[role="muted"] {{
        color: {p["text_secondary"]};
        font-size: 12px;
    }}

    QLabel#StatusBadge {{
        border-radius: 12px;
        padding: 4px 12px;
        font-size: 12px;
        font-weight: 700;
    }}

    QLabel#StatusBadge[tone="neutral"] {{
        background-color: rgba(148, 163, 184, 0.14);
        border: 1px solid rgba(148, 163, 184, 0.3);
        color: {p["text_secondary"]};
    }}

    QLabel#StatusBadge[tone="success"] {{
        background-color: {p["status_green_soft"]};
        border: 1px solid rgba(16, 185, 129, 0.45);
        color: #6EE7B7;
    }}

    QLabel#StatusBadge[tone="warning"] {{
        background-color: {p["status_amber_soft"]};
        border: 1px solid rgba(245, 158, 11, 0.45);
        color: #FCD34D;
    }}

    QLabel#StatusBadge[tone="danger"] {{
        background-color: {p["status_red_soft"]};
        border: 1px solid rgba(239, 68, 68, 0.45);
        color: #FCA5A5;
    }}

    QPushButton[role="primary-connect"] {{
        background-color: {p["accent_cyan"]};
        color: #06121E;
        border: none;
        border-radius: 10px;
        padding: 12px 24px;
        font-size: 14px;
        font-weight: 700;
    }}

    QPushButton[role="primary-connect"]:hover {{
        background-color: {p["accent_cyan_hover"]};
    }}

    QPushButton[role="primary-connect"][connected="true"] {{
        background-color: {p["status_red_soft"]};
        color: #FCA5A5;
        border: 1px solid rgba(239, 68, 68, 0.55);
    }}

    QPushButton[role="primary-connect"][connected="true"]:hover {{
        background-color: rgba(239, 68, 68, 0.26);
    }}

    QPushButton[role="primary-connect"]:disabled {{
        background-color: #1E293B;
        color: {p["text_muted"]};
    }}

    QPushButton[role="secondary"] {{
        background-color: {p["bg_card_alt"]};
        color: {p["text_primary"]};
        border: 1px solid {p["border_subtle"]};
        border-radius: 8px;
        padding: 7px 14px;
        font-weight: 600;
    }}

    QPushButton[role="secondary"]:hover {{
        border-color: {p["accent_cyan"]};
        color: {p["accent_cyan_hover"]};
    }}

    QPushButton[role="secondary"]:disabled {{
        color: {p["text_muted"]};
        border-color: {p["border"]};
    }}

    QListWidget, QTableWidget, QPlainTextEdit {{
        background-color: {p["bg_input"]};
        border: 1px solid {p["border"]};
        border-radius: 8px;
        color: {p["text_primary"]};
        outline: none;
    }}

    QListWidget::item {{
        padding: 8px 10px;
        border-radius: 6px;
        margin: 2px 4px;
    }}

    QListWidget::item:selected {{
        background-color: {p["accent_cyan_soft"]};
        border: 1px solid rgba(34, 211, 238, 0.4);
        color: {p["accent_cyan_hover"]};
    }}

    QHeaderView::section {{
        background-color: {p["bg_card_alt"]};
        color: {p["text_secondary"]};
        border: none;
        border-bottom: 1px solid {p["border"]};
        padding: 6px 8px;
        font-weight: 600;
        font-size: 12px;
    }}

    QSpinBox, QLineEdit, QComboBox {{
        background-color: {p["bg_input"]};
        border: 1px solid {p["border_subtle"]};
        border-radius: 6px;
        padding: 6px 10px;
        color: {p["text_primary"]};
    }}

    QSpinBox:focus, QLineEdit:focus, QComboBox:focus {{
        border-color: {p["accent_cyan"]};
    }}

    QCheckBox {{
        spacing: 8px;
        color: {p["text_primary"]};
    }}

    QStatusBar {{
        background-color: {p["bg_sidebar"]};
        border-top: 1px solid {p["border"]};
        color: {p["text_secondary"]};
        font-size: 12px;
    }}

    QScrollArea {{
        border: none;
        background-color: transparent;
    }}
    """
