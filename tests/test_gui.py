from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import gc
import os
from pathlib import Path
import threading
import time
import unittest
import uuid

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QSettings  # noqa: E402
from PySide6.QtWebEngineCore import QWebEngineSettings  # noqa: E402
from PySide6.QtWidgets import QApplication, QSizePolicy  # noqa: E402

from gui.main_window import MainWindow  # noqa: E402


class MainWindowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self.settings_path = Path(__file__).with_name(
            f".test_settings_{uuid.uuid4().hex}.ini"
        )
        self.settings = QSettings(str(self.settings_path), QSettings.Format.IniFormat)

    def tearDown(self) -> None:
        self.settings.sync()
        self.settings = None
        gc.collect()
        self.settings_path.unlink(missing_ok=True)

    def test_window_builds_with_expected_workflow_tabs(self) -> None:
        window = MainWindow(self.settings)
        try:
            self.assertEqual(window.main_tabs.count(), 4)
            self.assertEqual(
                [window.main_tabs.tabText(index) for index in range(4)],
                ["Positions", "Payloads", "Settings", "Results"],
            )
            self.assertEqual(window.position_label.text(), "1 position · active P1")
            self.assertTrue(window.start_button.isEnabled())
            self.assertFalse(window.stop_button.isEnabled())
            self.assertFalse(window.url_encode_payloads_check.isChecked())
            self.assertFalse(window.invert_match_check.isChecked())
            self.assertEqual(len(window.position_payload_combos), 1)
            self.assertEqual(window.position_payload_combos[0].currentIndex(), 0)
            window.raw_request_edit.setPlainText(
                "GET /§user§/§password§ HTTP/1.1\nHost: example.test"
            )
            window._append_payload_set("Passwords", "one\ntwo")
            self.assertEqual(len(window.position_payload_combos), 2)
            self.assertEqual(
                [label.text().count("background-color:#0ea5a4") for label in window.position_mapping_labels],
                [1, 1],
            )
            self.assertIn("&nbsp;§user§&nbsp;", window.position_mapping_labels[0].text())
            self.assertIn(
                "&nbsp;§password§&nbsp;",
                window.position_mapping_labels[1].text(),
            )
            self.assertTrue(
                all(combo.minimumWidth() >= 180 for combo in window.position_payload_combos)
            )
            self.assertTrue(
                all(
                    label.sizePolicy().horizontalPolicy() == QSizePolicy.Policy.Ignored
                    for label in window.position_mapping_labels
                )
            )
            window.position_payload_combos[1].setCurrentIndex(1)
            self.assertEqual(
                [combo.currentIndex() for combo in window.position_payload_combos],
                [0, 1],
            )
            self.assertEqual(window.active_position_index, 1)
            self.assertEqual(
                [
                    bool(row.property("activePosition"))
                    for row in window.position_mapping_row_widgets
                ],
                [False, True],
            )
            self.assertEqual(
                [
                    selection.format.background().color().name()
                    for selection in window.raw_request_edit.extraSelections()
                ],
                ["#173c42", "#0ea5a4"],
            )
            cursor = window.raw_request_edit.textCursor()
            cursor.setPosition(window.raw_request_edit.toPlainText().index("§user§") + 2)
            window.raw_request_edit.setTextCursor(cursor)
            self.app.processEvents()
            self.assertEqual(window.active_position_index, 0)
            self.assertEqual(
                [
                    bool(row.property("activePosition"))
                    for row in window.position_mapping_row_widgets
                ],
                [True, False],
            )
            self.assertEqual(
                [
                    selection.format.background().color().name()
                    for selection in window.raw_request_edit.extraSelections()
                ],
                ["#0ea5a4", "#173c42"],
            )
            window.strategy_combo.setCurrentText("Battle Ram")
            window.position_payload_combos[1].setCurrentIndex(1)
            self.assertEqual(
                [combo.currentIndex() for combo in window.position_payload_combos],
                [1, 1],
            )
            self.assertEqual(
                [window.response_tabs.tabText(index) for index in range(4)],
                ["Browser", "Raw", "Headers", "Body"],
            )
            self.assertIsNone(window.browser_view)
            window._ensure_browser()
            self.assertIsNotNone(window.browser_page)
            self.assertFalse(
                window.browser_page.settings().testAttribute(
                    QWebEngineSettings.WebAttribute.JavascriptEnabled
                )
            )
        finally:
            window.close()

    def test_gui_runs_fuzzing_and_populates_response_viewer(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
                body = f"result={self.path}".encode()
                self.send_response(200 if self.path == "/good%20value" else 401)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _format: str, *_args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        window = MainWindow(self.settings)
        try:
            port = server.server_address[1]
            window.raw_request_edit.setPlainText(
                f"GET /§FUZZ§ HTTP/1.1\nHost: 127.0.0.1:{port}"
            )
            window.payload_edit.setPlainText("must-not-be-used")
            window._append_payload_set(
                "Selected fuzz set",
                "good value\nmissing",
            )
            window.position_payload_combos[0].setCurrentIndex(1)
            self.assertEqual(window.position_payload_combos[0].currentIndex(), 1)
            window.match_edit.setPlainText("result=")
            window.url_encode_payloads_check.setChecked(True)
            window.start_fuzzing()
            self.assertTrue(window.results_table.isSortingEnabled())

            deadline = time.monotonic() + 5
            while window.worker is not None and time.monotonic() < deadline:
                self.app.processEvents()
                time.sleep(0.01)
            self.app.processEvents()

            self.assertIsNone(window.worker, "GUI fuzz thread did not finish in time")
            self.assertTrue(window.results_table.isSortingEnabled())
            self.assertEqual(len(window.records), 2)
            self.assertEqual(
                {record.status_code for record in window.records.values()},
                {200, 401},
            )
            self.assertTrue(
                any("/good%20value" in record.request_raw for record in window.records.values())
            )
            self.assertFalse(
                any("must-not-be-used" in record.request_raw for record in window.records.values())
            )
            self.assertEqual(
                [window.result_proxy.index(row, 0).data() for row in range(2)],
                ["1", "2"],
            )
            window.results_table.setCurrentIndex(window.result_proxy.index(0, 0))
            self.app.processEvents()
            self.assertIn("GET /", window.request_view.toPlainText())
            self.assertIn("result=/", window.response_body_view.toPlainText())
            window.response_tabs.setCurrentIndex(0)
            window._view_response_source()
            self.assertIs(
                window.response_tabs.currentWidget(),
                window.response_body_view,
            )
        finally:
            window.close()
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=2)

    def test_payload_set_names_and_contents_persist(self) -> None:
        window = MainWindow(self.settings)
        try:
            window.payload_set_list.item(0).setText("Login payloads")
            window.payload_edit.setPlainText("admin@example.test\npass word")
            window._append_payload_set(
                "API payloads",
                "alpha\nbeta",
            )
            window.position_payload_combos[0].setCurrentIndex(1)
            window._save_payload_sets()
        finally:
            window.close()

        restored_settings = QSettings(str(self.settings_path), QSettings.Format.IniFormat)
        restored = MainWindow(restored_settings)
        try:
            self.assertEqual(
                restored.payload_set_names,
                ["Login payloads", "API payloads"],
            )
            self.assertEqual(
                restored.payload_documents,
                ["admin@example.test\npass word", "alpha\nbeta"],
            )
            self.assertEqual(restored.payload_set_list.item(0).text(), "Login payloads")
            self.assertEqual(restored.position_payload_combos[0].currentIndex(), 1)
        finally:
            restored.close()
            restored_settings.sync()

    def test_large_wordlist_is_imported_lazily_without_editor_rendering(self) -> None:
        wordlist_path = Path(__file__).with_name(f".large_wordlist_{uuid.uuid4().hex}.txt")
        wordlist_path.write_text("alpha\n\nbeta\ngamma\n", encoding="utf-8")
        window = MainWindow(self.settings)
        try:
            window.PAYLOAD_PREVIEW_MAX_BYTES = 1
            window._begin_payload_file_import(str(wordlist_path))
            deadline = time.monotonic() + 5
            while window.payload_file_loader is not None and time.monotonic() < deadline:
                self.app.processEvents()
                time.sleep(0.01)
            self.app.processEvents()

            self.assertIsNone(window.payload_file_loader, "Wordlist import did not finish in time")
            self.assertEqual(window.payload_file_counts[0], 3)
            self.assertEqual(window.payload_edit.toPlainText(), "")
            self.assertTrue(window.payload_edit.isReadOnly())
            self.assertIn("Contents are not displayed", window.payload_source_label.text())
            self.assertEqual(list(window._payload_sets()[0]), ["alpha", "beta", "gamma"])
        finally:
            window.close()
            wordlist_path.unlink(missing_ok=True)

    def test_forkstrike_uses_the_set_mapped_to_each_fuzzing_field(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
                body = self.path.encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _format: str, *_args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        window = MainWindow(self.settings)
        try:
            port = server.server_address[1]
            window.raw_request_edit.setPlainText(
                f"GET /§user§/§password§ HTTP/1.1\nHost: 127.0.0.1:{port}"
            )
            window.payload_edit.setPlainText("alice\nbob")
            window.payload_set_list.item(0).setText("Usernames")
            window._append_payload_set("Passwords", "one\ntwo")
            window.strategy_combo.setCurrentText("Forkstrike")
            window.position_payload_combos[0].setCurrentIndex(0)
            window.position_payload_combos[1].setCurrentIndex(1)
            window.start_fuzzing()

            deadline = time.monotonic() + 5
            while window.worker is not None and time.monotonic() < deadline:
                self.app.processEvents()
                time.sleep(0.01)
            self.app.processEvents()

            self.assertIsNone(window.worker, "GUI fuzz thread did not finish in time")
            requests = {record.request_raw for record in window.records.values()}
            self.assertEqual(len(requests), 2)
            self.assertTrue(any("GET /alice/one " in request for request in requests))
            self.assertTrue(any("GET /bob/two " in request for request in requests))
            self.assertFalse(any("/alice/alice" in request for request in requests))
        finally:
            window.close()
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
