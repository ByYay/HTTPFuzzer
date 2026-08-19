from __future__ import annotations

import asyncio
import html
import json
import re
import statistics
import threading
from pathlib import Path

from PySide6.QtCore import QSettings, Qt, QThread, QTimer, QUrl, Signal
from PySide6.QtGui import QColor, QCloseEvent, QFont, QTextCharFormat, QTextCursor
from PySide6.QtWebEngineCore import (
    QWebEnginePage,
    QWebEngineProfile,
    QWebEngineSettings,
    QWebEngineUrlRequestInfo,
    QWebEngineUrlRequestInterceptor,
)
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QSplitter,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from core.fuzz_engine import FuzzEngine
from core.payload_engine import (
    PayloadError,
    fuzz_case_count,
    extract_positions,
    generate_fuzz_cases,
    render_positions,
    validate_payload_sets,
)
from core.request_parser import RequestParseError, parse_raw_request
from core.response_analyzer import ResponseAnalyzer, RuleError
from models.entities import AnalysisRules, FuzzConfig, FuzzStrategy, ResponseRecord


SAMPLE_REQUEST = """POST /login HTTP/1.1
Host: 127.0.0.1:8000
Content-Type: application/x-www-form-urlencoded

username=admin&password=§FUZZ§"""


class NumericTableItem(QTableWidgetItem):
    SORT_ROLE = Qt.ItemDataRole.UserRole + 1

    def __lt__(self, other: QTableWidgetItem) -> bool:
        left = self.data(self.SORT_ROLE)
        right = other.data(self.SORT_ROLE)
        if left is not None and right is not None:
            return left < right
        return super().__lt__(other)


class PositionMappingRow(QWidget):
    clicked = Signal()

    def mousePressEvent(self, event) -> None:  # type: ignore[no-untyped-def]
        self.clicked.emit()
        super().mousePressEvent(event)


class PositionPayloadCombo(QComboBox):
    focused = Signal()

    def focusInEvent(self, event) -> None:  # type: ignore[no-untyped-def]
        self.focused.emit()
        super().focusInEvent(event)

    def mousePressEvent(self, event) -> None:  # type: ignore[no-untyped-def]
        self.focused.emit()
        super().mousePressEvent(event)


class OfflinePreviewInterceptor(QWebEngineUrlRequestInterceptor):
    """Keep rendered responses offline so viewing hostile HTML cannot call its origin."""

    ALLOWED_SCHEMES = {"about", "data", "blob"}

    def interceptRequest(self, info: QWebEngineUrlRequestInfo) -> None:
        if info.requestUrl().scheme().lower() not in self.ALLOWED_SCHEMES:
            info.block(True)


class OfflinePreviewPage(QWebEnginePage):
    """Reject top-level navigation away from the captured response document."""

    ALLOWED_SCHEMES = {"about", "data", "blob"}

    def acceptNavigationRequest(
        self,
        url: QUrl,
        navigation_type: QWebEnginePage.NavigationType,
        is_main_frame: bool,
    ) -> bool:
        del navigation_type, is_main_frame
        return url.scheme().lower() in self.ALLOWED_SCHEMES


class FuzzWorker(QThread):
    result_ready = Signal(object)
    fuzz_completed = Signal(bool)
    fuzz_failed = Signal(str)

    def __init__(
        self,
        raw_template: str,
        strategy: FuzzStrategy,
        payload_sets: list[list[str]],
        config: FuzzConfig,
        rules: AnalysisRules,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.raw_template = raw_template
        self.strategy = strategy
        self.payload_sets = payload_sets
        self.config = config
        self.rules = rules
        self.stop_event = threading.Event()

    def stop(self) -> None:
        self.stop_event.set()

    def run(self) -> None:
        try:
            analyzer = ResponseAnalyzer(self.rules)
            engine = FuzzEngine(self.config, analyzer, self.stop_event)
            cases = generate_fuzz_cases(
                self.raw_template,
                self.strategy,
                self.payload_sets,
                self.config.url_encode_payloads,
            )
            stopped = asyncio.run(engine.run(cases, self.result_ready.emit))
        except Exception as exc:  # The exception is surfaced in the GUI thread.
            self.fuzz_failed.emit(f"{type(exc).__name__}: {exc}")
            return
        self.fuzz_completed.emit(stopped)


class MainWindow(QMainWindow):
    PAYLOAD_SETTINGS_KEY = "payload_sets/v1"
    POSITION_MAPPING_SETTINGS_KEY = "payload_sets/position_mapping_v1"

    def __init__(self, settings: QSettings | None = None) -> None:
        super().__init__()
        self.setWindowTitle("HTTP Fuzzer — Authorized Security Testing")
        self.resize(1180, 800)
        self.setMinimumSize(760, 560)

        self.settings = settings if settings is not None else QSettings(
            "Local Security Tools", "HTTP Fuzzer"
        )
        self.payload_set_names, self.payload_documents = self._load_payload_sets()
        self.position_payload_set_indices = self._load_position_payload_mapping()
        self.active_payload_index = 0
        self.active_position_index: int | None = 0
        self._loading_payload = False
        self._updating_payload_names = False
        self._updating_position_mapping = False
        self.records: dict[int, ResponseRecord] = {}
        self.worker: FuzzWorker | None = None
        self.expected_results = 0
        self.completed_results = 0
        self._fuzz_outcome = ""

        self._payload_save_timer = QTimer(self)
        self._payload_save_timer.setSingleShot(True)
        self._payload_save_timer.setInterval(400)
        self._payload_save_timer.timeout.connect(self._save_payload_sets)

        self._build_ui()
        self._apply_dark_theme()
        self._refresh_position_state()
        self.statusBar().showMessage(
            "Ready — use only on systems you own or are explicitly authorized to test."
        )

    def _build_ui(self) -> None:
        root = QWidget()
        root_layout = QVBoxLayout(root)
        root_layout.setContentsMargins(10, 10, 10, 8)
        root_layout.setSpacing(8)

        toolbar = QHBoxLayout()
        title = QLabel("HTTP FUZZER")
        title.setObjectName("titleLabel")
        toolbar.addWidget(title)
        toolbar.addSpacing(14)
        toolbar.addWidget(QLabel("Fuzz strategy"))
        self.strategy_combo = QComboBox()
        self.strategy_combo.addItems([strategy.value for strategy in FuzzStrategy])
        self.strategy_combo.setMinimumWidth(150)
        toolbar.addWidget(self.strategy_combo)
        toolbar.addStretch(1)
        self.progress_label = QLabel("Idle")
        self.progress_label.setObjectName("mutedLabel")
        toolbar.addWidget(self.progress_label)
        self.start_button = QPushButton("Run Fuzzing")
        self.start_button.setObjectName("startButton")
        self.start_button.clicked.connect(self.start_fuzzing)
        toolbar.addWidget(self.start_button)
        self.stop_button = QPushButton("Stop")
        self.stop_button.setObjectName("stopButton")
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self.stop_fuzzing)
        toolbar.addWidget(self.stop_button)
        root_layout.addLayout(toolbar)

        self.main_tabs = QTabWidget()
        self.main_tabs.addTab(self._build_positions_tab(), "Positions")
        self.main_tabs.addTab(self._build_payloads_tab(), "Payloads")
        self.main_tabs.addTab(self._build_settings_tab(), "Settings")
        self.main_tabs.addTab(self._build_results_tab(), "Results")
        root_layout.addWidget(self.main_tabs, 1)

        self.setCentralWidget(root)

    def _build_positions_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)

        header = QHBoxLayout()
        header.addWidget(QLabel("Raw HTTP Request Editor"))
        header.addStretch(1)
        self.position_label = QLabel("0 positions")
        self.position_label.setObjectName("mutedLabel")
        header.addWidget(self.position_label)
        self.add_marker_button = QPushButton("Add §")
        self.add_marker_button.setToolTip("Wrap the selected text in injection markers")
        self.add_marker_button.clicked.connect(self.add_marker)
        header.addWidget(self.add_marker_button)
        self.clear_marker_button = QPushButton("Clear §")
        self.clear_marker_button.clicked.connect(self.clear_markers)
        header.addWidget(self.clear_marker_button)
        layout.addLayout(header)

        self.raw_request_edit = QPlainTextEdit(SAMPLE_REQUEST)
        self.raw_request_edit.setObjectName("requestEditor")
        self.raw_request_edit.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.raw_request_edit.setTabStopDistance(28)
        self.raw_request_edit.textChanged.connect(self._refresh_position_state)
        self.raw_request_edit.cursorPositionChanged.connect(
            self._position_cursor_changed
        )
        layout.addWidget(self.raw_request_edit, 1)

        hint = QLabel(
            "Select any text and click Add §. Absolute URLs are accepted; relative paths use "
            "Host and the scheme selected in Settings."
        )
        hint.setObjectName("mutedLabel")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        return page

    def _build_payloads_tab(self) -> QWidget:
        page = QWidget()
        layout = QHBoxLayout(page)

        left = QVBoxLayout()
        left.addWidget(QLabel("Payload sets — select one to edit"))
        self.payload_set_list = QListWidget()
        self.payload_set_list.addItems(self.payload_set_names)
        for row in range(self.payload_set_list.count()):
            item = self.payload_set_list.item(row)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsEditable)
        self.payload_set_list.setCurrentRow(0)
        self.payload_set_list.currentRowChanged.connect(self._payload_set_changed)
        self.payload_set_list.itemChanged.connect(self._payload_name_changed)
        left.addWidget(self.payload_set_list, 1)

        set_buttons = QHBoxLayout()
        add_set_button = QPushButton("+ Set")
        add_set_button.clicked.connect(self.add_payload_set)
        set_buttons.addWidget(add_set_button)
        rename_set_button = QPushButton("Rename")
        rename_set_button.clicked.connect(self.rename_payload_set)
        set_buttons.addWidget(rename_set_button)
        remove_set_button = QPushButton("− Set")
        remove_set_button.clicked.connect(self.remove_payload_set)
        set_buttons.addWidget(remove_set_button)
        left.addLayout(set_buttons)

        left_widget = QWidget()
        left_widget.setLayout(left)
        left_widget.setMaximumWidth(240)
        layout.addWidget(left_widget)

        right = QVBoxLayout()
        mapping_group = QGroupBox("Fuzzing field → payload set")
        mapping_group_layout = QVBoxLayout(mapping_group)
        self.position_mapping_scroll = QScrollArea()
        self.position_mapping_scroll.setWidgetResizable(True)
        self.position_mapping_scroll.setMinimumHeight(95)
        self.position_mapping_scroll.setMaximumHeight(190)
        self.position_mapping_rows = QWidget()
        self.position_mapping_layout = QVBoxLayout(self.position_mapping_rows)
        self.position_mapping_layout.setContentsMargins(6, 6, 6, 6)
        self.position_mapping_scroll.setWidget(self.position_mapping_rows)
        mapping_group_layout.addWidget(self.position_mapping_scroll)
        self.payload_set_usage_label = QLabel()
        self.payload_set_usage_label.setObjectName("mutedLabel")
        self.payload_set_usage_label.setWordWrap(True)
        mapping_group_layout.addWidget(self.payload_set_usage_label)
        right.addWidget(mapping_group)

        payload_toolbar = QHBoxLayout()
        payload_toolbar.addWidget(QLabel("One payload per line"))
        payload_toolbar.addStretch(1)
        load_button = QPushButton("Load File…")
        load_button.clicked.connect(self.load_payload_file)
        payload_toolbar.addWidget(load_button)
        add_payload_button = QPushButton("Add Payload")
        add_payload_button.clicked.connect(self.add_payload)
        payload_toolbar.addWidget(add_payload_button)
        delete_payload_button = QPushButton("Delete Selected")
        delete_payload_button.clicked.connect(self.delete_selected_payloads)
        payload_toolbar.addWidget(delete_payload_button)
        right.addLayout(payload_toolbar)

        self.payload_edit = QPlainTextEdit(self.payload_documents[0])
        self.payload_edit.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.payload_edit.textChanged.connect(self._payload_text_changed)
        right.addWidget(self.payload_edit, 1)
        self.position_payload_combos: list[QComboBox] = []
        self.position_mapping_row_widgets: list[PositionMappingRow] = []
        self.position_mapping_labels: list[QLabel] = []
        self.strategy_combo.currentTextChanged.connect(
            self._update_payload_mapping_mode
        )
        self._rebuild_position_payload_mapping()
        self._update_payload_mapping_mode(self.strategy_combo.currentText())
        right_widget = QWidget()
        right_widget.setLayout(right)
        layout.addWidget(right_widget, 1)
        return page

    def _build_settings_tab(self) -> QWidget:
        content = QWidget()
        content_layout = QVBoxLayout(content)

        request_group = QGroupBox("Request engine")
        form = QFormLayout(request_group)
        self.workers_spin = QSpinBox()
        self.workers_spin.setRange(1, 100)
        self.workers_spin.setValue(5)
        form.addRow("Concurrent workers", self.workers_spin)

        self.timeout_spin = QDoubleSpinBox()
        self.timeout_spin.setRange(0.1, 300.0)
        self.timeout_spin.setDecimals(1)
        self.timeout_spin.setValue(10.0)
        self.timeout_spin.setSuffix(" s")
        form.addRow("Request timeout", self.timeout_spin)

        self.delay_spin = QDoubleSpinBox()
        self.delay_spin.setRange(0.0, 60.0)
        self.delay_spin.setDecimals(3)
        self.delay_spin.setSingleStep(0.1)
        self.delay_spin.setSuffix(" s")
        self.delay_spin.setToolTip("Minimum global delay between request starts")
        form.addRow("Delay between requests", self.delay_spin)

        self.follow_redirects_check = QCheckBox("Follow HTTP redirects")
        form.addRow("", self.follow_redirects_check)
        self.verify_tls_check = QCheckBox("Verify TLS certificates")
        self.verify_tls_check.setChecked(True)
        form.addRow("", self.verify_tls_check)

        self.scheme_combo = QComboBox()
        self.scheme_combo.addItem("Auto (443 → HTTPS, otherwise HTTP)", None)
        self.scheme_combo.addItem("HTTPS", "https")
        self.scheme_combo.addItem("HTTP", "http")
        form.addRow("Target scheme", self.scheme_combo)

        self.proxy_edit = QLineEdit()
        self.proxy_edit.setPlaceholderText("http://127.0.0.1:8080 (optional)")
        form.addRow("HTTP proxy", self.proxy_edit)

        self.user_agent_edit = QLineEdit("HTTPFuzzer/1.0 (authorized-security-testing)")
        form.addRow("User-Agent", self.user_agent_edit)

        self.url_encode_payloads_check = QCheckBox(
            "URL-encode payload values before insertion"
        )
        self.url_encode_payloads_check.setToolTip(
            "Uses UTF-8 percent-encoding. Example: a b&é → a%20b%26%C3%A9"
        )
        form.addRow("Payload encoding", self.url_encode_payloads_check)

        self.retry_spin = QSpinBox()
        self.retry_spin.setRange(0, 10)
        self.retry_spin.setValue(0)
        self.retry_spin.setToolTip("Additional attempts after transport errors")
        form.addRow("Retry count", self.retry_spin)
        content_layout.addWidget(request_group)

        analysis_group = QGroupBox("Grep / Match and extraction")
        analysis_layout = QGridLayout(analysis_group)
        analysis_layout.addWidget(QLabel("Match patterns — one string or regex per line"), 0, 0)
        analysis_layout.addWidget(QLabel("Extraction regex — one expression per line"), 0, 1)
        self.match_edit = QPlainTextEdit()
        self.match_edit.setPlaceholderText("Invalid password\nWelcome\nadmin")
        self.match_edit.setMaximumHeight(150)
        analysis_layout.addWidget(self.match_edit, 1, 0)
        self.extract_edit = QPlainTextEdit()
        self.extract_edit.setPlaceholderText('token["\\\'=:\\s]+([A-Za-z0-9._-]+)')
        self.extract_edit.setMaximumHeight(150)
        analysis_layout.addWidget(self.extract_edit, 1, 1)
        flags_layout = QHBoxLayout()
        self.match_regex_check = QCheckBox("Treat match patterns as regex")
        flags_layout.addWidget(self.match_regex_check)
        self.case_sensitive_check = QCheckBox("Case sensitive")
        flags_layout.addWidget(self.case_sensitive_check)
        flags_layout.addStretch(1)
        analysis_layout.addLayout(flags_layout, 2, 0, 1, 2)
        self.invert_match_check = QCheckBox(
            "Invert match — mark responses where none of the patterns are present"
        )
        self.invert_match_check.setToolTip(
            "Example: with 'invalid', responses that do not contain 'invalid' are marked."
        )
        analysis_layout.addWidget(self.invert_match_check, 3, 0, 1, 2)
        content_layout.addWidget(analysis_group)
        content_layout.addStretch(1)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(content)
        page = QWidget()
        page_layout = QVBoxLayout(page)
        page_layout.setContentsMargins(0, 0, 0, 0)
        page_layout.addWidget(scroll)
        return page

    def _build_results_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        filter_layout = QHBoxLayout()
        filter_layout.addWidget(QLabel("Filter"))
        self.filter_edit = QLineEdit()
        self.filter_edit.setClearButtonEnabled(True)
        self.filter_edit.setPlaceholderText("Search payload, status, match, length…")
        self.filter_edit.textChanged.connect(self.apply_result_filter)
        filter_layout.addWidget(self.filter_edit, 1)
        self.result_count_label = QLabel("0 results")
        self.result_count_label.setObjectName("mutedLabel")
        filter_layout.addWidget(self.result_count_label)
        layout.addLayout(filter_layout)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.results_table = QTableWidget(0, 8)
        self.results_table.setHorizontalHeaderLabels(
            ["#", "Payload", "Status", "Length", "Words", "Lines", "Time", "Match"]
        )
        self.results_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.results_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.results_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.results_table.setAlternatingRowColors(True)
        self.results_table.setSortingEnabled(True)
        self.results_table.verticalHeader().setVisible(False)
        header = self.results_table.horizontalHeader()
        header.setStretchLastSection(True)
        header.resizeSection(0, 55)
        header.resizeSection(1, 260)
        header.resizeSection(2, 80)
        header.resizeSection(3, 80)
        header.resizeSection(4, 70)
        header.resizeSection(5, 65)
        header.resizeSection(6, 90)
        self.results_table.currentCellChanged.connect(self.show_selected_record)
        splitter.addWidget(self.results_table)

        self.viewer_tabs = QTabWidget()
        self.request_view = self._read_only_text_view()
        self.viewer_tabs.addTab(self.request_view, "Request")
        response_page = QWidget()
        response_layout = QVBoxLayout(response_page)
        response_layout.setContentsMargins(0, 0, 0, 0)
        self.response_tabs = QTabWidget()
        browser_panel = QWidget()
        self.browser_layout = QVBoxLayout(browser_panel)
        self.browser_layout.setContentsMargins(0, 0, 0, 0)
        browser_toolbar = QHBoxLayout()
        browser_status = QLabel("Offline Chromium preview — scripts and network disabled")
        browser_status.setObjectName("mutedLabel")
        browser_toolbar.addWidget(browser_status)
        browser_toolbar.addStretch(1)
        source_button = QPushButton("View Source")
        source_button.clicked.connect(self._view_response_source)
        browser_toolbar.addWidget(source_button)
        self.browser_layout.addLayout(browser_toolbar)
        self.browser_placeholder = QLabel(
            "Select a result to start the Chromium response preview."
        )
        self.browser_placeholder.setObjectName("mutedLabel")
        self.browser_placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.browser_layout.addWidget(self.browser_placeholder, 1)
        self.browser_view: QWebEngineView | None = None
        self.browser_profile: QWebEngineProfile | None = None
        self.browser_interceptor: OfflinePreviewInterceptor | None = None
        self.browser_page: OfflinePreviewPage | None = None

        self.response_raw_view = self._read_only_text_view()
        self.response_headers_view = self._read_only_text_view()
        self.response_body_view = self._read_only_text_view()
        self.response_tabs.addTab(browser_panel, "Browser")
        self.response_tabs.addTab(self.response_raw_view, "Raw")
        self.response_tabs.addTab(self.response_headers_view, "Headers")
        self.response_tabs.addTab(self.response_body_view, "Body")
        response_layout.addWidget(self.response_tabs)
        self.viewer_tabs.addTab(response_page, "Response")
        splitter.addWidget(self.viewer_tabs)
        splitter.setSizes([430, 240])
        layout.addWidget(splitter, 1)
        return page

    def _ensure_browser(self) -> QWebEngineView:
        if self.browser_view is not None:
            return self.browser_view

        self.browser_placeholder.hide()
        self.browser_view = QWebEngineView()
        self.browser_profile = QWebEngineProfile(self.browser_view)
        self.browser_profile.setHttpCacheType(
            QWebEngineProfile.HttpCacheType.MemoryHttpCache
        )
        self.browser_profile.setPersistentCookiesPolicy(
            QWebEngineProfile.PersistentCookiesPolicy.NoPersistentCookies
        )
        self.browser_interceptor = OfflinePreviewInterceptor(self.browser_profile)
        self.browser_profile.setUrlRequestInterceptor(self.browser_interceptor)
        self.browser_page = OfflinePreviewPage(self.browser_profile, self.browser_view)
        self.browser_view.setPage(self.browser_page)
        browser_settings = self.browser_page.settings()
        for attribute in (
            QWebEngineSettings.WebAttribute.JavascriptEnabled,
            QWebEngineSettings.WebAttribute.JavascriptCanOpenWindows,
            QWebEngineSettings.WebAttribute.LocalStorageEnabled,
            QWebEngineSettings.WebAttribute.PluginsEnabled,
            QWebEngineSettings.WebAttribute.FullScreenSupportEnabled,
            QWebEngineSettings.WebAttribute.HyperlinkAuditingEnabled,
            QWebEngineSettings.WebAttribute.DnsPrefetchEnabled,
            QWebEngineSettings.WebAttribute.WebGLEnabled,
            QWebEngineSettings.WebAttribute.LocalContentCanAccessRemoteUrls,
            QWebEngineSettings.WebAttribute.LocalContentCanAccessFileUrls,
            QWebEngineSettings.WebAttribute.AllowRunningInsecureContent,
        ):
            browser_settings.setAttribute(attribute, False)
        self.browser_layout.addWidget(self.browser_view, 1)
        self.browser_view.setHtml(self._empty_browser_document(), QUrl("about:blank"))
        return self.browser_view

    @staticmethod
    def _read_only_text_view() -> QPlainTextEdit:
        view = QPlainTextEdit()
        view.setReadOnly(True)
        view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        return view

    def add_marker(self) -> None:
        cursor = self.raw_request_edit.textCursor()
        selected = cursor.selectedText().replace("\u2029", "\n")
        replacement = f"§{selected}§" if selected else "§FUZZ§"
        cursor.insertText(replacement)
        self.raw_request_edit.setTextCursor(cursor)
        self.raw_request_edit.setFocus()

    def clear_markers(self) -> None:
        cursor = self.raw_request_edit.textCursor()
        position = cursor.position()
        text = self.raw_request_edit.toPlainText().replace("§", "")
        self.raw_request_edit.setPlainText(text)
        cursor = self.raw_request_edit.textCursor()
        cursor.setPosition(min(position, len(text)))
        self.raw_request_edit.setTextCursor(cursor)

    def _refresh_position_state(self) -> None:
        text = self.raw_request_edit.toPlainText()
        try:
            positions = extract_positions(text)
            if positions and (
                self.active_position_index is None
                or self.active_position_index >= len(positions)
            ):
                self.active_position_index = 0
            elif not positions:
                self.active_position_index = None
            self._update_position_label(len(positions))
            self.position_label.setStyleSheet("")
        except PayloadError:
            positions = []
            self.active_position_index = None
            self.position_label.setText("Unbalanced § markers")
            self.position_label.setStyleSheet("color: #ff6b6b;")

        self._refresh_position_highlights()
        if hasattr(self, "position_mapping_layout"):
            self._rebuild_position_payload_mapping()

    def _position_cursor_changed(self) -> None:
        cursor = self.raw_request_edit.textCursor()
        selection_start = cursor.selectionStart()
        selection_end = cursor.selectionEnd()
        for position_index, match in enumerate(
            re.finditer(r"§[^§]*§", self.raw_request_edit.toPlainText(), re.DOTALL)
        ):
            if cursor.hasSelection():
                selected = selection_start < match.end() and selection_end > match.start()
            else:
                selected = match.start() <= cursor.position() <= match.end()
            if selected:
                self._set_active_position(position_index)
                return

    def _set_active_position(self, position_index: int) -> None:
        position_count = len(
            list(re.finditer(r"§[^§]*§", self.raw_request_edit.toPlainText(), re.DOTALL))
        )
        if not 0 <= position_index < position_count:
            return
        self.active_position_index = position_index
        self._update_position_label(position_count)
        self._refresh_position_highlights()
        self._refresh_position_mapping_highlights()

    def _update_position_label(self, position_count: int) -> None:
        suffix = "position" if position_count == 1 else "positions"
        active = (
            f" · active P{self.active_position_index + 1}"
            if self.active_position_index is not None and position_count
            else ""
        )
        self.position_label.setText(f"{position_count} {suffix}{active}")

    def _refresh_position_highlights(self) -> None:
        text = self.raw_request_edit.toPlainText()
        selections: list[QTextEdit.ExtraSelection] = []
        for position_index, match in enumerate(re.finditer(r"§[^§]*§", text, re.DOTALL)):
            selection = QTextEdit.ExtraSelection()
            cursor = self.raw_request_edit.textCursor()
            cursor.setPosition(match.start())
            cursor.setPosition(match.end(), QTextCursor.MoveMode.KeepAnchor)
            selection.cursor = cursor
            char_format = QTextCharFormat()
            if position_index == self.active_position_index:
                char_format.setBackground(QColor("#0ea5a4"))
                char_format.setForeground(QColor("#ffffff"))
                char_format.setFontWeight(QFont.Weight.Bold)
                char_format.setFontUnderline(True)
            else:
                char_format.setBackground(QColor("#173c42"))
                char_format.setForeground(QColor("#9ddce3"))
            selection.format = char_format
            selections.append(selection)
        self.raw_request_edit.setExtraSelections(selections)

    def _payload_text_changed(self) -> None:
        if not self._loading_payload and 0 <= self.active_payload_index < len(
            self.payload_documents
        ):
            self.payload_documents[self.active_payload_index] = self.payload_edit.toPlainText()
            self._schedule_payload_save()

    def _payload_set_changed(self, new_index: int) -> None:
        if new_index < 0 or new_index >= len(self.payload_documents):
            return
        self.active_payload_index = new_index
        self._loading_payload = True
        self.payload_edit.setPlainText(self.payload_documents[new_index])
        self._loading_payload = False

    def add_payload_set(self) -> None:
        default_name = f"Payload set {len(self.payload_documents) + 1}"
        name, accepted = QInputDialog.getText(
            self, "Add payload set", "Set name", text=default_name
        )
        if not accepted:
            return
        name = name.strip() or default_name
        self._append_payload_set(name)
        self._save_payload_sets()

    def _append_payload_set(
        self,
        name: str,
        content: str = "",
    ) -> int:
        index = len(self.payload_documents)
        self.payload_set_names.append(name)
        self.payload_documents.append(content)
        self._updating_payload_names = True
        self.payload_set_list.addItem(name)
        item = self.payload_set_list.item(self.payload_set_list.count() - 1)
        item.setFlags(item.flags() | Qt.ItemFlag.ItemIsEditable)
        self._updating_payload_names = False
        self.payload_set_list.setCurrentRow(index)
        self._rebuild_position_payload_mapping()
        return index

    def rename_payload_set(self) -> None:
        index = self.payload_set_list.currentRow()
        if index < 0:
            return
        current_name = self.payload_set_names[index]
        name, accepted = QInputDialog.getText(
            self, "Rename payload set", "Set name", text=current_name
        )
        if not accepted:
            return
        name = name.strip()
        if not name:
            QMessageBox.information(self, "Payload set name", "The set name cannot be empty.")
            return
        self.payload_set_list.item(index).setText(name)

    def _payload_name_changed(self, item: QListWidgetItem) -> None:
        if self._updating_payload_names:
            return
        index = self.payload_set_list.row(item)
        if index < 0 or index >= len(self.payload_set_names):
            return
        name = item.text().strip()
        if not name:
            name = self.payload_set_names[index]
            self._updating_payload_names = True
            item.setText(name)
            self._updating_payload_names = False
            return
        self.payload_set_names[index] = name
        if item.text() != name:
            self._updating_payload_names = True
            item.setText(name)
            self._updating_payload_names = False
        self._rebuild_position_payload_mapping()
        self._schedule_payload_save()

    def remove_payload_set(self) -> None:
        if len(self.payload_documents) == 1:
            QMessageBox.information(self, "Payload sets", "At least one payload set is required.")
            return
        index = self.payload_set_list.currentRow()
        if index < 0:
            return
        new_mapping: list[int] = []
        for mapped_index in self.position_payload_set_indices:
            if mapped_index == index:
                new_mapping.append(min(index, len(self.payload_documents) - 2))
            elif mapped_index > index:
                new_mapping.append(mapped_index - 1)
            else:
                new_mapping.append(mapped_index)
        self.position_payload_set_indices = new_mapping
        self.payload_set_names.pop(index)
        self.payload_documents.pop(index)
        self.payload_set_list.takeItem(index)
        self.payload_set_list.setCurrentRow(min(index, len(self.payload_documents) - 1))
        self._rebuild_position_payload_mapping()
        self._save_payload_sets()

    def _update_payload_mapping_mode(self, strategy_text: str) -> None:
        strategy = FuzzStrategy(strategy_text)
        if strategy == FuzzStrategy.SNIPE:
            self.payload_set_usage_label.setText(
                "The active row is highlighted. Snipe tests each field separately with the "
                "set selected on its row."
            )
        elif strategy == FuzzStrategy.BATTLE_RAM:
            self.payload_set_usage_label.setText(
                "The active row is highlighted. Battle Ram uses one shared set; changing "
                "any row updates every row."
            )
        elif strategy == FuzzStrategy.FORKSTRIKE:
            self.payload_set_usage_label.setText(
                "The active row is highlighted. Forkstrike advances the selected field sets "
                "together, row by row."
            )
        else:
            self.payload_set_usage_label.setText(
                "The active row is highlighted. Cluster Blast tries every combination of the "
                "selected field sets."
            )
        self._rebuild_position_payload_mapping()

    def _rebuild_position_payload_mapping(self) -> None:
        while self.position_mapping_layout.count():
            layout_item = self.position_mapping_layout.takeAt(0)
            widget = layout_item.widget()
            if widget is not None:
                widget.deleteLater()
        self.position_payload_combos = []
        self.position_mapping_row_widgets = []
        self.position_mapping_labels = []

        try:
            position_count = len(extract_positions(self.raw_request_edit.toPlainText()))
        except PayloadError:
            position_count = 0

        if position_count == 0:
            message = QLabel("Add balanced §...§ markers in the Positions tab.")
            message.setObjectName("mutedLabel")
            self.position_mapping_layout.addWidget(message)
            self.position_mapping_layout.addStretch(1)
            return

        previous_mapping = list(self.position_payload_set_indices)
        normalized_mapping: list[int] = []
        for position_index in range(position_count):
            default_index = min(position_index, len(self.payload_documents) - 1)
            existing_index = (
                self.position_payload_set_indices[position_index]
                if position_index < len(self.position_payload_set_indices)
                else default_index
            )
            if not 0 <= existing_index < len(self.payload_documents):
                existing_index = default_index
            normalized_mapping.append(existing_index)
        self.position_payload_set_indices = normalized_mapping + previous_mapping[position_count:]

        contexts = self._position_contexts()
        strategy = FuzzStrategy(self.strategy_combo.currentText())
        shared_index = normalized_mapping[0]
        self._updating_position_mapping = True
        for position_index in range(position_count):
            row_widget = PositionMappingRow()
            row_widget.setObjectName("positionMappingRow")
            row_widget.clicked.connect(
                lambda field_index=position_index: self._set_active_position(field_index)
            )
            row_layout = QHBoxLayout(row_widget)
            row_layout.setContentsMargins(8, 6, 8, 6)
            plain_context, rich_context = contexts[position_index]
            label = QLabel(rich_context)
            label.setObjectName("positionMappingLabel")
            label.setTextFormat(Qt.TextFormat.RichText)
            label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
            label.setToolTip(plain_context)
            label.setSizePolicy(
                QSizePolicy.Policy.Ignored,
                QSizePolicy.Policy.Preferred,
            )
            row_layout.addWidget(label, 1)
            combo = PositionPayloadCombo()
            combo.addItems(self.payload_set_names)
            display_index = (
                shared_index
                if strategy == FuzzStrategy.BATTLE_RAM
                else normalized_mapping[position_index]
            )
            combo.setCurrentIndex(display_index)
            combo.setMinimumWidth(180)
            combo.currentIndexChanged.connect(
                lambda set_index, field_index=position_index: (
                    self._position_payload_mapping_changed(field_index, set_index)
                )
            )
            combo.activated.connect(
                lambda _set_index, field_index=position_index: (
                    self._set_active_position(field_index)
                )
            )
            combo.focused.connect(
                lambda field_index=position_index: self._set_active_position(field_index)
            )
            row_layout.addWidget(combo)
            self.position_mapping_layout.addWidget(row_widget)
            self.position_payload_combos.append(combo)
            self.position_mapping_row_widgets.append(row_widget)
            self.position_mapping_labels.append(label)
        self._updating_position_mapping = False
        self.position_mapping_layout.addStretch(1)
        self._refresh_position_mapping_highlights()

    def _refresh_position_mapping_highlights(self) -> None:
        if not hasattr(self, "position_mapping_row_widgets"):
            return
        for position_index, row_widget in enumerate(self.position_mapping_row_widgets):
            active = position_index == self.active_position_index
            row_widget.setProperty("activePosition", active)
            if active:
                row_widget.setStyleSheet(
                    "QWidget#positionMappingRow { background: #123f3b; "
                    "border: 1px solid #22c7a9; border-radius: 4px; } "
                    "QLabel#positionMappingLabel { background: transparent; color: #ffffff; "
                    "font-weight: 600; }"
                )
            else:
                row_widget.setStyleSheet(
                    "QWidget#positionMappingRow { background: #191b1f; "
                    "border: 1px solid #34383f; border-radius: 4px; } "
                    "QLabel#positionMappingLabel { background: transparent; color: #b9bec5; }"
                )

    def _position_payload_mapping_changed(
        self,
        position_index: int,
        set_index: int,
    ) -> None:
        if self._updating_position_mapping or not 0 <= set_index < len(
            self.payload_documents
        ):
            return
        self._set_active_position(position_index)
        strategy = FuzzStrategy(self.strategy_combo.currentText())
        if strategy == FuzzStrategy.BATTLE_RAM:
            for visible_index in range(len(self.position_payload_combos)):
                self.position_payload_set_indices[visible_index] = set_index
            self._updating_position_mapping = True
            for combo in self.position_payload_combos:
                combo.setCurrentIndex(set_index)
            self._updating_position_mapping = False
        elif 0 <= position_index < len(self.position_payload_set_indices):
            self.position_payload_set_indices[position_index] = set_index
        self._schedule_payload_save()

    def _position_contexts(self) -> list[tuple[str, str]]:
        raw_request = self.raw_request_edit.toPlainText()
        contexts: list[tuple[str, str]] = []
        for position_number, match in enumerate(
            re.finditer(r"§[^§]*§", raw_request, re.DOTALL),
            start=1,
        ):
            start = max(0, match.start() - 32)
            end = min(len(raw_request), match.end() + 32)
            prefix = re.sub(r"\s+", " ", raw_request[start : match.start()])
            target = re.sub(r"\s+", " ", match.group(0))
            suffix = re.sub(r"\s+", " ", raw_request[match.end() : end])
            leading_ellipsis = "…" if start > 0 else ""
            trailing_ellipsis = "…" if end < len(raw_request) else ""
            plain_context = (
                f"Position {position_number}: {leading_ellipsis}{prefix}{target}{suffix}"
                f"{trailing_ellipsis}"
            ).strip()
            rich_context = (
                f"<b>Position {position_number}:</b> {leading_ellipsis}"
                f"{html.escape(prefix)}"
                '<span style="background-color:#0ea5a4;color:#ffffff;font-weight:700;">'
                f"&nbsp;{html.escape(target)}&nbsp;</span>"
                f"{html.escape(suffix)}{trailing_ellipsis}"
            )
            contexts.append((plain_context, rich_context))
        return contexts

    def load_payload_file(self) -> None:
        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Load payload list",
            "",
            "Text files (*.txt *.lst *.csv);;All files (*)",
        )
        if not filename:
            return
        try:
            text = Path(filename).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            QMessageBox.critical(self, "Could not load payloads", str(exc))
            return
        self.payload_edit.setPlainText(text.rstrip("\r\n"))

    def add_payload(self) -> None:
        value, accepted = QInputDialog.getText(self, "Add payload", "Payload")
        if not accepted:
            return
        current = self.payload_edit.toPlainText()
        self.payload_edit.setPlainText(f"{current}\n{value}" if current else value)
        cursor = self.payload_edit.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        self.payload_edit.setTextCursor(cursor)

    def delete_selected_payloads(self) -> None:
        cursor = self.payload_edit.textCursor()
        document = self.payload_edit.document()
        start_block = document.findBlock(cursor.selectionStart()).blockNumber()
        end_position = max(cursor.selectionStart(), cursor.selectionEnd() - 1)
        end_block = document.findBlock(end_position).blockNumber()
        lines = self.payload_edit.toPlainText().split("\n")
        del lines[start_block : end_block + 1]
        self.payload_edit.setPlainText("\n".join(lines))

    def _payload_sets(self) -> list[list[str]]:
        self._payload_text_changed()
        return [
            [line.rstrip("\r") for line in document.splitlines() if line.rstrip("\r") != ""]
            for document in self.payload_documents
        ]

    def _load_payload_sets(self) -> tuple[list[str], list[str]]:
        default_names = ["Payload set 1"]
        default_documents = ["admin\ntest\npassword\n123456"]
        serialized = self.settings.value(self.PAYLOAD_SETTINGS_KEY, "")
        if not isinstance(serialized, str) or not serialized:
            return default_names, default_documents
        try:
            saved_sets = json.loads(serialized)
        except (TypeError, json.JSONDecodeError):
            return default_names, default_documents
        if not isinstance(saved_sets, list) or not saved_sets:
            return default_names, default_documents

        names: list[str] = []
        documents: list[str] = []
        for index, saved_set in enumerate(saved_sets, start=1):
            if not isinstance(saved_set, dict):
                continue
            name = saved_set.get("name")
            content = saved_set.get("content")
            if not isinstance(content, str):
                continue
            if not isinstance(name, str) or not name.strip():
                name = f"Payload set {index}"
            names.append(name.strip())
            documents.append(content)
        if not names:
            return default_names, default_documents
        return names, documents

    def _load_position_payload_mapping(self) -> list[int]:
        serialized = self.settings.value(self.POSITION_MAPPING_SETTINGS_KEY, "")
        if isinstance(serialized, str) and serialized:
            try:
                values = json.loads(serialized)
            except (TypeError, json.JSONDecodeError):
                values = []
            if isinstance(values, list):
                mapping = [value for value in values if isinstance(value, int)]
                if len(mapping) == len(values):
                    return mapping

        legacy_value = self.settings.value("payload_sets/selected_single_set", 0)
        try:
            return [int(legacy_value)]
        except (TypeError, ValueError):
            return []

    def _schedule_payload_save(self) -> None:
        self._payload_save_timer.start()

    def _save_payload_sets(self) -> None:
        saved_sets = [
            {"name": name, "content": content}
            for name, content in zip(self.payload_set_names, self.payload_documents)
        ]
        self.settings.setValue(
            self.PAYLOAD_SETTINGS_KEY,
            json.dumps(saved_sets, ensure_ascii=False),
        )
        self.settings.setValue(
            self.POSITION_MAPPING_SETTINGS_KEY,
            json.dumps(self.position_payload_set_indices),
        )
        self.settings.sync()

    def _payload_sets_for_strategy(
        self,
        strategy: FuzzStrategy,
        payload_sets: list[list[str]],
        position_count: int,
    ) -> list[list[str]]:
        if position_count < 1:
            raise PayloadError("Add at least one injection position with § markers.")
        if len(self.position_payload_set_indices) < position_count:
            raise PayloadError("Select a payload set for every fuzzing position.")
        mapped_sets: list[list[str]] = []
        for position_index in range(position_count):
            set_index = self.position_payload_set_indices[position_index]
            if set_index < 0 or set_index >= len(payload_sets):
                raise PayloadError(
                    f"Select a valid payload set for position {position_index + 1}."
                )
            mapped_sets.append(payload_sets[set_index])
        if strategy == FuzzStrategy.BATTLE_RAM:
            return [mapped_sets[0]]
        return mapped_sets

    def _analysis_rules(self) -> AnalysisRules:
        return AnalysisRules(
            match_patterns=[line for line in self.match_edit.toPlainText().splitlines() if line],
            match_as_regex=self.match_regex_check.isChecked(),
            case_sensitive=self.case_sensitive_check.isChecked(),
            invert_match=self.invert_match_check.isChecked(),
            extraction_patterns=[
                line for line in self.extract_edit.toPlainText().splitlines() if line
            ],
        )

    def _fuzz_config(self) -> FuzzConfig:
        return FuzzConfig(
            workers=self.workers_spin.value(),
            timeout_seconds=self.timeout_spin.value(),
            delay_seconds=self.delay_spin.value(),
            follow_redirects=self.follow_redirects_check.isChecked(),
            verify_tls=self.verify_tls_check.isChecked(),
            proxy=self.proxy_edit.text().strip(),
            user_agent=self.user_agent_edit.text(),
            retry_count=self.retry_spin.value(),
            scheme_override=self.scheme_combo.currentData(),
            url_encode_payloads=self.url_encode_payloads_check.isChecked(),
        )

    def start_fuzzing(self) -> None:
        if self.worker and self.worker.isRunning():
            return
        raw_template = self.raw_request_edit.toPlainText()
        self._save_payload_sets()
        strategy = FuzzStrategy(self.strategy_combo.currentText())
        all_payload_sets = self._payload_sets()
        rules = self._analysis_rules()
        config = self._fuzz_config()

        try:
            originals = extract_positions(raw_template)
            payload_sets = self._payload_sets_for_strategy(
                strategy,
                all_payload_sets,
                len(originals),
            )
            validate_payload_sets(strategy, len(originals), payload_sets)
            clean_request = render_positions(raw_template, originals)
            parse_raw_request(clean_request, config.scheme_override)
            ResponseAnalyzer(rules)
            total = fuzz_case_count(strategy, len(originals), payload_sets)
        except (PayloadError, RequestParseError, RuleError) as exc:
            QMessageBox.warning(self, "Cannot start fuzzing", str(exc))
            return

        if total > 100_000:
            answer = QMessageBox.question(
                self,
                "Large fuzz run",
                f"This configuration generates {total:,} requests. Continue?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return

        self._clear_results()
        self.expected_results = total
        self.completed_results = 0
        self.progress_label.setText(f"0 / {total:,}")
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self._fuzz_outcome = ""
        self.main_tabs.setCurrentIndex(3)
        self.statusBar().showMessage(
            f"Fuzzing running — {strategy.value}, {total:,} requests"
        )

        self.worker = FuzzWorker(
            raw_template,
            strategy,
            payload_sets,
            config,
            rules,
            self,
        )
        self.worker.result_ready.connect(self.add_result)
        self.worker.fuzz_completed.connect(self._fuzz_completed)
        self.worker.fuzz_failed.connect(self._fuzz_failed)
        self.worker.finished.connect(self._fuzz_thread_closed)
        self.worker.start()

    def stop_fuzzing(self) -> None:
        if self.worker and self.worker.isRunning():
            self.worker.stop()
            self.stop_button.setEnabled(False)
            self.progress_label.setText(
                f"Stopping… {self.completed_results:,} / {self.expected_results:,}"
            )
            self.statusBar().showMessage("Stopping fuzzing and cancelling pending requests…")

    def _fuzz_completed(self, stopped: bool) -> None:
        if stopped:
            self._fuzz_outcome = (
                f"Stopped — {self.completed_results:,} of {self.expected_results:,} completed"
            )
        else:
            self._fuzz_outcome = f"Completed — {self.completed_results:,} requests"
        self.progress_label.setText(self._fuzz_outcome)
        self.statusBar().showMessage(self._fuzz_outcome)

    def _fuzz_failed(self, error: str) -> None:
        self._fuzz_outcome = f"Fuzzing failed — {error}"
        self.progress_label.setText("Failed")
        self.statusBar().showMessage(self._fuzz_outcome)
        QMessageBox.critical(self, "Fuzzing failed", error)

    def _fuzz_thread_closed(self) -> None:
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        if not self._fuzz_outcome:
            self.progress_label.setText("Stopped")
        self.results_table.setSortingEnabled(True)
        worker = self.worker
        self.worker = None
        if worker is not None:
            worker.deleteLater()

    def _clear_results(self) -> None:
        self.records.clear()
        self.results_table.setSortingEnabled(False)
        self.results_table.setRowCount(0)
        self.results_table.horizontalHeader().setSortIndicator(
            0, Qt.SortOrder.AscendingOrder
        )
        self.result_count_label.setText("0 results")
        for viewer in (
            self.request_view,
            self.response_raw_view,
            self.response_headers_view,
            self.response_body_view,
        ):
            viewer.clear()
        if self.browser_view is not None:
            self.browser_view.setHtml(self._empty_browser_document(), QUrl("about:blank"))

    def add_result(self, record: ResponseRecord) -> None:
        self.records[record.sequence] = record
        sorting = self.results_table.isSortingEnabled()
        self.results_table.setSortingEnabled(False)
        row = self.results_table.rowCount()
        self.results_table.insertRow(row)

        sequence_item = NumericTableItem(str(record.sequence))
        sequence_item.setData(NumericTableItem.SORT_ROLE, record.sequence)
        sequence_item.setData(Qt.ItemDataRole.UserRole, record.sequence)
        self.results_table.setItem(row, 0, sequence_item)
        self.results_table.setItem(row, 1, QTableWidgetItem(record.payload_label))

        status_text = str(record.status_code) if record.status_code is not None else "ERR"
        status_item = NumericTableItem(status_text)
        status_item.setData(
            NumericTableItem.SORT_ROLE,
            record.status_code if record.status_code is not None else -1,
        )
        if record.error:
            status_item.setToolTip(record.error)
        self.results_table.setItem(row, 2, status_item)
        self._set_numeric_cell(row, 3, str(record.length), record.length)
        self._set_numeric_cell(row, 4, str(record.words), record.words)
        self._set_numeric_cell(row, 5, str(record.lines), record.lines)
        self._set_numeric_cell(row, 6, f"{record.elapsed_ms:.0f} ms", record.elapsed_ms)
        match_item = QTableWidgetItem(record.match_summary)
        match_item.setToolTip(record.match_summary)
        self.results_table.setItem(row, 7, match_item)

        self.results_table.setSortingEnabled(sorting)
        self.completed_results += 1
        self.progress_label.setText(
            f"{self.completed_results:,} / {self.expected_results:,}"
        )
        self.result_count_label.setText(f"{len(self.records):,} results")
        self._refresh_outlier_marks()
        self.apply_result_filter(self.filter_edit.text())

    def _set_numeric_cell(self, row: int, column: int, text: str, value: float) -> None:
        item = NumericTableItem(text)
        item.setData(NumericTableItem.SORT_ROLE, value)
        self.results_table.setItem(row, column, item)

    def _refresh_outlier_marks(self) -> None:
        neutral = QColor(Qt.GlobalColor.transparent)
        status_color = QColor("#31577d")
        length_color = QColor("#3d356f")
        time_color = QColor("#56477d")
        error_color = QColor("#6e2931")
        records = list(self.records.values())

        successful = [record for record in records if record.status_code is not None]
        status_counts: dict[int, int] = {}
        for record in successful:
            assert record.status_code is not None
            status_counts[record.status_code] = status_counts.get(record.status_code, 0) + 1
        modal_status_count = max(status_counts.values(), default=0)

        lengths = [record.length for record in successful]
        times = [record.elapsed_ms for record in successful]
        median_length = statistics.median(lengths) if lengths else 0
        median_time = statistics.median(times) if times else 0

        for row in range(self.results_table.rowCount()):
            for column in (2, 3, 6):
                item = self.results_table.item(row, column)
                if item:
                    item.setBackground(neutral)
            sequence_item = self.results_table.item(row, 0)
            if not sequence_item:
                continue
            record = self.records.get(sequence_item.data(Qt.ItemDataRole.UserRole))
            if not record:
                continue
            if record.status_code is None:
                self.results_table.item(row, 2).setBackground(error_color)
                continue
            if (
                len(successful) >= 3
                and status_counts.get(record.status_code, 0) < modal_status_count
                and status_counts.get(record.status_code, 0) <= max(1, len(successful) // 3)
            ):
                self.results_table.item(row, 2).setBackground(status_color)
            if len(lengths) >= 4 and abs(record.length - median_length) > max(
                30, median_length * 0.25
            ):
                self.results_table.item(row, 3).setBackground(length_color)
            if len(times) >= 4 and abs(record.elapsed_ms - median_time) > max(
                300, median_time
            ):
                self.results_table.item(row, 6).setBackground(time_color)

    def apply_result_filter(self, text: str) -> None:
        needle = text.casefold().strip()
        for row in range(self.results_table.rowCount()):
            row_text = " ".join(
                self.results_table.item(row, column).text()
                for column in range(self.results_table.columnCount())
                if self.results_table.item(row, column)
            ).casefold()
            self.results_table.setRowHidden(row, bool(needle and needle not in row_text))

    def show_selected_record(self, current_row: int, _current_column: int, *_: int) -> None:
        if current_row < 0:
            return
        item = self.results_table.item(current_row, 0)
        if not item:
            return
        record = self.records.get(item.data(Qt.ItemDataRole.UserRole))
        if not record:
            return
        self.request_view.setPlainText(record.request_raw)
        self.response_raw_view.setPlainText(record.response_raw)
        headers = "\n".join(f"{name}: {value}" for name, value in record.response_headers)
        self.response_headers_view.setPlainText(headers)
        self.response_body_view.setPlainText(record.response_body)
        self._show_response_in_browser(record)

    def _view_response_source(self) -> None:
        self.response_tabs.setCurrentWidget(self.response_body_view)

    def _show_response_in_browser(self, record: ResponseRecord) -> None:
        browser_view = self._ensure_browser()
        content_type = next(
            (
                value.casefold()
                for name, value in record.response_headers
                if name.casefold() == "content-type"
            ),
            "",
        )
        body_bytes = record.response_body.encode("utf-8", errors="replace")
        is_html = "text/html" in content_type or "application/xhtml+xml" in content_type
        if is_html and len(body_bytes) <= 1_500_000:
            document = record.response_body
        else:
            truncated = len(body_bytes) > 1_500_000
            body = record.response_body[:750_000] if truncated else record.response_body
            notice = (
                '<div class="notice">Large response: browser preview was truncated. '
                "Use View Source for the complete body.</div>"
                if truncated
                else ""
            )
            document = (
                "<!doctype html><html><head><meta charset=\"utf-8\"><style>"
                "body{margin:0;padding:18px;background:#141619;color:#e8e8e8;"
                "font:14px/1.45 'Cascadia Mono',Consolas,monospace;}"
                ".notice{padding:10px;margin-bottom:14px;background:#123f3b;color:#9de7dc;}"
                "pre{white-space:pre-wrap;overflow-wrap:anywhere;margin:0;}"
                "</style></head><body>"
                f"{notice}<pre>{html.escape(body)}</pre></body></html>"
            )
        browser_view.setHtml(document, QUrl("about:blank"))

    @staticmethod
    def _empty_browser_document() -> str:
        return (
            "<!doctype html><html><body style=\"margin:0;background:#141619;color:#8f969f;"
            "font:14px 'Segoe UI',sans-serif;display:flex;align-items:center;"
            "justify-content:center;height:100vh\">Select a result to preview its response."
            "</body></html>"
        )

    def closeEvent(self, event: QCloseEvent) -> None:
        self._save_payload_sets()
        if self.browser_view is not None:
            self.browser_view.stop()
        if self.worker and self.worker.isRunning():
            self.worker.stop()
            if not self.worker.wait(3000):
                QMessageBox.warning(
                    self,
                    "Fuzzing still stopping",
                    "Pending network operations are still being cancelled. Try closing again shortly.",
                )
                event.ignore()
                return
        event.accept()

    def _apply_dark_theme(self) -> None:
        self.setStyleSheet(
            """
            QMainWindow, QWidget { background: #1b1d20; color: #e7e7e7; }
            QWidget { font-family: "Segoe UI", sans-serif; font-size: 10pt; }
            #titleLabel { color: #35d0ba; font-size: 13pt; font-weight: 700; }
            #mutedLabel { color: #9ba2ab; }
            QTabWidget::pane { border: 1px solid #373b42; background: #202328; }
            QTabBar::tab { background: #292d33; color: #bfc4ca; padding: 8px 18px; }
            QTabBar::tab:selected { color: #ffffff; background: #363b43;
                                    border-top: 2px solid #35d0ba; }
            QPushButton { background: #30343a; border: 1px solid #484d55;
                          border-radius: 3px; padding: 6px 12px; }
            QPushButton:hover { background: #3b4048; border-color: #60666f; }
            QPushButton:disabled { color: #686d74; background: #25282c; }
            #startButton { background: #0f6f65; border-color: #22c7a9; font-weight: 600; }
            #startButton:hover { background: #138578; }
            #stopButton { background: #6e2931; border-color: #9b414c; }
            QPlainTextEdit, QLineEdit, QListWidget, QTableWidget, QComboBox,
            QSpinBox, QDoubleSpinBox { background: #141619; color: #e8e8e8;
                                     border: 1px solid #3b3f46; selection-background-color: #176b73; }
            QPlainTextEdit { font-family: "Cascadia Mono", "Consolas", monospace; font-size: 10pt; }
            #requestEditor { font-size: 11pt; }
            QHeaderView::section { background: #2b2f35; color: #d8dadd;
                                   border: 0; border-right: 1px solid #41464e; padding: 6px; }
            QTableWidget { gridline-color: #30343a; alternate-background-color: #1d2024; }
            QTableWidget::item:selected { background: #165e69; }
            QGroupBox { border: 1px solid #3b3f46; border-radius: 4px; margin-top: 10px;
                        padding-top: 12px; font-weight: 600; }
            QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px; }
            QScrollArea { border: none; }
            QToolTip { background: #101214; color: #ffffff; border: 1px solid #555b64; }
            """
        )
