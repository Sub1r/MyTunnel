"""Reusable PySide6 UI components for the MyTunnel desktop interface."""

from __future__ import annotations

from pathlib import Path
import sys

from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon, QPixmap
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)


def resolve_resources_dir() -> Path:
    """Resolve the `resources/` directory in both source runs and frozen PyInstaller `--onedir` builds."""
    meipass = getattr(sys, "_MEIPASS", None)
    if getattr(sys, "frozen", False) and meipass:
        return Path(meipass) / "resources"
    return Path(__file__).resolve().parent.parent / "resources"


ICONS_DIR = resolve_resources_dir() / "icons"


def load_icon(filename: str) -> QIcon:
    """Load an SVG icon safely from `resources/icons/`."""
    path = resolve_resources_dir() / "icons" / filename
    if path.exists():
        return QIcon(str(path))
    return QIcon()


def load_pixmap(filename: str, size: int = 24) -> QPixmap:
    """Load a scaled QPixmap from `resources/icons/`."""
    icon = load_icon(filename)
    return icon.pixmap(size, size)


class StatusBadge(QLabel):
    """Pill badge indicating connection or diagnostic health state."""

    def __init__(self, text: str = "Disconnected", tone: str = "neutral", parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.setObjectName("StatusBadge")
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_state(text, tone)

    def set_state(self, text: str, tone: str) -> None:
        self.setText(text)
        self.setProperty("tone", tone)
        self.style().unpolish(self)
        self.style().polish(self)


class SectionCard(QFrame):
    """Standard elevated dark card container with an optional header title and action widget."""

    def __init__(
        self,
        title: str = "",
        right_widget: QWidget | None = None,
        object_name: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        if object_name:
            self.setObjectName(object_name)
        else:
            self.setProperty("card", True)

        self.root_layout = QVBoxLayout(self)
        self.root_layout.setContentsMargins(16, 14, 16, 14)
        self.root_layout.setSpacing(10)

        if title or right_widget is not None:
            header = QHBoxLayout()
            header.setContentsMargins(0, 0, 0, 0)
            if title:
                title_lbl = QLabel(title.upper())
                title_lbl.setProperty("role", "card-title")
                header.addWidget(title_lbl)
            header.addStretch()
            if right_widget is not None:
                header.addWidget(right_widget)
            self.root_layout.addLayout(header)


class MetricCard(SectionCard):
    """Compact KPI card displaying a title, primary monospace value, and secondary caption."""

    def __init__(
        self,
        title: str,
        initial_value: str = "--",
        initial_caption: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(title=title, parent=parent)

        self.value_label = QLabel(initial_value)
        self.value_label.setProperty("role", "metric-value")
        self.value_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

        self.caption_label = QLabel(initial_caption)
        self.caption_label.setProperty("role", "muted")
        self.caption_label.setWordWrap(True)

        self.root_layout.addWidget(self.value_label)
        self.root_layout.addWidget(self.caption_label)

    def set_metric(self, value: str, caption: str = "") -> None:
        self.value_label.setText(value)
        self.caption_label.setText(caption)


class KeyValueRow(QWidget):
    """Two-column aligned key/value row used inside server & profile cards."""

    def __init__(self, label_text: str, value_text: str = "--", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 2, 0, 2)
        layout.setSpacing(12)

        self.key_label = QLabel(label_text)
        self.key_label.setProperty("role", "muted")
        self.key_label.setMinimumWidth(130)

        self.value_label = QLabel(value_text)
        self.value_label.setProperty("role", "mono-value")
        self.value_label.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self.value_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.value_label.setWordWrap(True)

        layout.addWidget(self.key_label)
        layout.addWidget(self.value_label, 1)

    def set_value(self, text: str) -> None:
        self.value_label.setText(text)


class SidebarNavButton(QPushButton):
    """Checkable sidebar navigation button with custom icon."""

    def __init__(self, text: str, icon_name: str, parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.setProperty("nav", True)
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        icon = load_icon(icon_name)
        if not icon.isNull():
            self.setIcon(icon)
