"""Main application window with sidebar navigation and status bar for MyTunnel."""

from __future__ import annotations

import platform
from collections.abc import Callable

from PySide6.QtCore import Qt, Slot
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QStatusBar,
    QVBoxLayout,
    QWidget,
)

from core.config_manager import ConfigManager
from core.version import APP_VERSION
from core.wireguard_manager import WireGuardManager, WireGuardWorker
from models.connection import AppSettings, DashboardSnapshot
from ui.components import SidebarNavButton, load_icon, load_pixmap
from ui.dashboard import DashboardPages
from ui.styles import build_stylesheet
from ui.telemetry_worker import MonitoringState, TelemetrySessionWorker


class MainWindow(QMainWindow):
    """Top-level Windows desktop shell for MyTunnel."""

    def __init__(
        self,
        settings: AppSettings | None = None,
        wireguard_manager: WireGuardManager | None = None,
        config_manager: ConfigManager | None = None,
        parent: QWidget | None = None,
        *,
        worker_factory: Callable[[WireGuardManager], WireGuardWorker] | None = None,
        telemetry_worker_factory: Callable[[], TelemetrySessionWorker] | None = None,
        expected_helper_sha256: str | None = None,
        expected_launcher_sha256: str | None = None,
        expected_launcher_signer: str | None = None,
    ) -> None:
        super().__init__(parent)
        self.settings = settings or AppSettings()
        self._pending_close = False

        self.setWindowTitle("MyTunnel — Personal WireGuard VPN")
        self.resize(1140, 740)
        self.setMinimumSize(940, 620)
        icon = load_icon("shield.svg")
        if not icon.isNull():
            self.setWindowIcon(icon)

        self.setStyleSheet(build_stylesheet())

        central = QWidget()
        central.setObjectName("MainContainer")
        self.setCentralWidget(central)

        root_layout = QHBoxLayout(central)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # Left navigation sidebar
        sidebar = self._build_sidebar()
        root_layout.addWidget(sidebar)

        # Status bar (created before DashboardPages emits initial snapshot)
        status_bar = QStatusBar()
        self.setStatusBar(status_bar)

        # Main stacked dashboard views
        self.dashboard = DashboardPages(
            settings=self.settings,
            wireguard_manager=wireguard_manager,
            config_manager=config_manager,
            worker_factory=worker_factory,
            telemetry_worker_factory=telemetry_worker_factory,
            expected_helper_sha256=expected_helper_sha256,
            expected_launcher_sha256=expected_launcher_sha256,
            expected_launcher_signer=expected_launcher_signer,
        )
        self.dashboard.snapshot_updated.connect(self._update_status_bar_from_snapshot)
        self.dashboard.all_operations_finished.connect(self._complete_deferred_close)
        root_layout.addWidget(self.dashboard, 1)

        self._update_status_bar_from_snapshot(self.dashboard._snapshot)  # noqa: SLF001

    def _build_sidebar(self) -> QFrame:
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(220)

        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(14, 18, 14, 16)
        layout.setSpacing(8)

        # Brand header
        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        logo = QLabel()
        logo.setPixmap(load_pixmap("shield.svg", 28))
        brand_text = QVBoxLayout()
        brand_text.setSpacing(0)
        title = QLabel("MyTunnel")
        title.setObjectName("BrandTitle")
        subtitle = QLabel("WIREGUARD DESKTOP")
        subtitle.setObjectName("BrandSubtitle")
        brand_text.addWidget(title)
        brand_text.addWidget(subtitle)
        brand_row.addWidget(logo)
        brand_row.addLayout(brand_text)
        brand_row.addStretch()
        layout.addLayout(brand_row)

        layout.addSpacing(14)

        # Exclusive navigation button group
        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)

        self.btn_overview = SidebarNavButton("  Overview", "power.svg")
        self.btn_profiles = SidebarNavButton("  Profiles", "server.svg")
        self.btn_diagnostics = SidebarNavButton("  Diagnostics", "activity.svg")
        self.btn_settings = SidebarNavButton("  Settings", "settings.svg")

        nav_buttons = (
            self.btn_overview,
            self.btn_profiles,
            self.btn_diagnostics,
            self.btn_settings,
        )
        for idx, btn in enumerate(nav_buttons):
            self.nav_group.addButton(btn, idx)
            layout.addWidget(btn)

        self.btn_overview.setChecked(True)
        self.nav_group.idClicked.connect(self._on_nav_selected)

        layout.addStretch()

        # Footer badge explaining current milestone & privacy posture
        footer_card = QFrame()
        footer_card.setProperty("card", True)
        footer_layout = QVBoxLayout(footer_card)
        footer_layout.setContentsMargins(12, 10, 12, 10)
        footer_layout.setSpacing(4)
        m_lbl = QLabel(f"MyTunnel {APP_VERSION}")
        m_lbl.setStyleSheet("font-weight: 700; font-size: 11px; color: #22D3EE;")
        p_lbl = QLabel("Zero Telemetry · DPAPI Vault")
        p_lbl.setProperty("role", "muted")
        p_lbl.setAlignment(Qt.AlignmentFlag.AlignLeft)
        footer_layout.addWidget(m_lbl)
        footer_layout.addWidget(p_lbl)
        layout.addWidget(footer_card)

        return sidebar

    def _on_nav_selected(self, page_index: int) -> None:
        self.dashboard.set_active_page(page_index)

    def _update_status_bar_from_snapshot(self, snapshot: DashboardSnapshot) -> None:
        py_ver = platform.python_version()
        if snapshot.is_dev_preview:
            self.statusBar().showMessage(
                f"MyTunnel · DEVELOPMENT PREVIEW (Sample Data) · Python {py_ver}"
            )
            return
        wg_text = (
            f"WireGuard {snapshot.wireguard_version}"
            if snapshot.wireguard_installed
            else "WireGuard Not Installed"
        )
        mon_suffix = ""
        if self.dashboard.monitoring_state != MonitoringState.MONITORING_STOPPED:
            mon_suffix = f" · {self.dashboard.monitoring_state.value}"
        self.statusBar().showMessage(
            f"MyTunnel · {wg_text} · {snapshot.state.value}{mon_suffix} · Profiles: {len(snapshot.profiles)} · Python {py_ver}"
        )

    def closeEvent(self, event: QCloseEvent) -> None:
        """Refuse new work and defer close safely until any active QThread finishes."""
        self.dashboard.begin_shutdown()
        if self.dashboard.has_running_operations():
            # Keep window/dashboard alive until background QThread exits naturally;
            # hide immediately instead of blocking the GUI event loop or calling terminate().
            self._pending_close = True
            self.hide()
            event.ignore()
            return
        event.accept()

    @Slot()
    def _complete_deferred_close(self) -> None:
        if self._pending_close and not self.dashboard.has_running_operations():
            self._pending_close = False
            self.close()
