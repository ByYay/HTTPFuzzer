from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading
import time
import unittest
import uuid

import httpx

from core.fuzz_engine import FuzzEngine
from core.payload_engine import (
    FilePayloadSource,
    PayloadError,
    fuzz_case_count,
    extract_positions,
    generate_fuzz_cases,
    inspect_payload_file,
    render_positions,
)
from core.request_parser import RequestParseError, parse_raw_request
from core.response_analyzer import ResponseAnalyzer, RuleError
from models.entities import AnalysisRules, FuzzConfig, FuzzStrategy


TEMPLATE = """POST /login?tenant=§acme§ HTTP/1.1
Host: example.test
Cookie: sid=abc; mode=lab
Content-Type: application/x-www-form-urlencoded

username=§admin§&password=§FUZZ§"""


class RequestParserTests(unittest.TestCase):
    def test_parses_relative_request_headers_cookies_and_body(self) -> None:
        request = parse_raw_request(render_positions(TEMPLATE, ["acme", "admin", "secret"]))
        self.assertEqual(request.method, "POST")
        self.assertEqual(request.url, "http://example.test/login?tenant=acme")
        self.assertEqual(request.cookies, {"sid": "abc", "mode": "lab"})
        self.assertEqual(request.body, "username=admin&password=secret")

    def test_scheme_override_and_absolute_url(self) -> None:
        relative = parse_raw_request("GET / HTTP/1.1\nHost: example.test:8443", "https")
        absolute = parse_raw_request("GET http://example.test/a HTTP/1.1", "https")
        self.assertEqual(relative.url, "https://example.test:8443/")
        self.assertEqual(absolute.url, "https://example.test/a")

    def test_requires_host_for_relative_target(self) -> None:
        with self.assertRaises(RequestParseError):
            parse_raw_request("GET / HTTP/1.1")


class PayloadEngineTests(unittest.TestCase):
    def test_large_payload_file_stays_lazy_and_can_drive_cluster_blast(self) -> None:
        path = Path(__file__).with_name(f".core_wordlist_{uuid.uuid4().hex}.txt")
        try:
            path.write_text("alpha\n\nbeta\ngamma\n", encoding="utf-8")
            inspection = inspect_payload_file(path, preview_limit_bytes=1)
            self.assertIsNone(inspection.preview_text)
            self.assertEqual(inspection.payload_count, 3)

            source = FilePayloadSource(inspection.path, inspection.payload_count)
            self.assertEqual(len(source), 3)
            self.assertEqual(list(source), ["alpha", "beta", "gamma"])
            cases = list(
                generate_fuzz_cases(
                    "GET /§A§/§B§ HTTP/1.1\nHost: example.test",
                    FuzzStrategy.CLUSTER_BLAST,
                    [source, ["1", "2"]],
                )
            )
            self.assertEqual(len(cases), 6)
            self.assertIn("GET /gamma/2 ", cases[-1].raw_request)
        finally:
            path.unlink(missing_ok=True)

    def test_small_payload_file_returns_editor_preview(self) -> None:
        path = Path(__file__).with_name(f".core_small_wordlist_{uuid.uuid4().hex}.txt")
        try:
            path.write_text("one\ntwo\n", encoding="utf-8")
            inspection = inspect_payload_file(path, preview_limit_bytes=1024)
            self.assertEqual(inspection.preview_text, "one\ntwo")
            self.assertEqual(inspection.payload_count, 2)
        finally:
            path.unlink(missing_ok=True)

    def test_extract_and_render_positions(self) -> None:
        self.assertEqual(extract_positions(TEMPLATE), ["acme", "admin", "FUZZ"])
        rendered = render_positions(TEMPLATE, ["one", "two", "three"])
        self.assertNotIn("§", rendered)
        self.assertIn("tenant=one", rendered)
        self.assertIn("username=two&password=three", rendered)

    def test_unbalanced_markers_are_rejected(self) -> None:
        with self.assertRaises(PayloadError):
            extract_positions("GET /§x HTTP/1.1")

    def test_snipe_changes_one_position_at_a_time(self) -> None:
        cases = list(
            generate_fuzz_cases(
                "GET /§A§/§B§ HTTP/1.1\nHost: example.test",
                FuzzStrategy.SNIPE,
                [["x", "y"]],
            )
        )
        self.assertEqual(len(cases), 4)
        self.assertIn("GET /x/B", cases[0].raw_request)
        self.assertIn("GET /A/x", cases[2].raw_request)

    def test_snipe_can_use_a_different_set_for_each_position(self) -> None:
        template = "GET /§A§/§B§ HTTP/1.1\nHost: example.test"
        sets = [["alice", "bob"], ["one"]]
        cases = list(generate_fuzz_cases(template, FuzzStrategy.SNIPE, sets))
        self.assertEqual(len(cases), 3)
        self.assertEqual(fuzz_case_count(FuzzStrategy.SNIPE, 2, sets), 3)
        self.assertIn("GET /alice/B", cases[0].raw_request)
        self.assertIn("GET /bob/B", cases[1].raw_request)
        self.assertIn("GET /A/one", cases[2].raw_request)

    def test_battle_ram_reuses_each_payload(self) -> None:
        cases = list(
            generate_fuzz_cases(
                "GET /§A§/§B§ HTTP/1.1\nHost: example.test",
                FuzzStrategy.BATTLE_RAM,
                [["x", "y"]],
            )
        )
        self.assertEqual([case.payloads for case in cases], [("x", "x"), ("y", "y")])

    def test_forkstrike_zips_and_cluster_blast_products(self) -> None:
        template = "GET /§A§/§B§ HTTP/1.1\nHost: example.test"
        sets = [["1", "2"], ["x", "y", "z"]]
        forkstrike = list(generate_fuzz_cases(template, FuzzStrategy.FORKSTRIKE, sets))
        cluster_blast = list(generate_fuzz_cases(template, FuzzStrategy.CLUSTER_BLAST, sets))
        self.assertEqual([case.payloads for case in forkstrike], [("1", "x"), ("2", "y")])
        self.assertEqual(len(cluster_blast), 6)
        self.assertEqual(fuzz_case_count(FuzzStrategy.CLUSTER_BLAST, 2, sets), 6)

    def test_payload_values_can_be_url_encoded_before_insertion(self) -> None:
        cases = list(
            generate_fuzz_cases(
                "GET /search?q=§FUZZ§ HTTP/1.1\nHost: example.test",
                FuzzStrategy.SNIPE,
                [["a b&é"]],
                url_encode_payloads=True,
            )
        )
        self.assertIn("q=a%20b%26%C3%A9", cases[0].raw_request)
        self.assertEqual(cases[0].payload_label, "P1: a b&é")
        self.assertEqual(cases[0].payloads, ("a b&é",))


class AnalyzerTests(unittest.TestCase):
    def test_literal_match_and_regex_extraction(self) -> None:
        analyzer = ResponseAnalyzer(
            AnalysisRules(
                match_patterns=["welcome", "missing"],
                extraction_patterns=[r"token=(\w+)"],
            )
        )
        result = analyzer.analyze("Welcome admin\ntoken=abc123")
        self.assertEqual(result.matches, ["welcome"])
        self.assertIn("abc123", result.extractions[0])
        self.assertEqual(result.lines, 2)

    def test_invalid_regex_is_rejected_before_fuzzing(self) -> None:
        with self.assertRaises(RuleError):
            ResponseAnalyzer(AnalysisRules(extraction_patterns=["("]))

    def test_inverted_match_marks_only_responses_without_any_pattern(self) -> None:
        analyzer = ResponseAnalyzer(
            AnalysisRules(
                match_patterns=["invalid", "denied"],
                invert_match=True,
            )
        )
        self.assertEqual(analyzer.analyze("Invalid password").matches, [])
        self.assertEqual(
            analyzer.analyze("Welcome admin").matches,
            ["Absent: invalid, denied"],
        )


class FuzzEngineTests(unittest.TestCase):
    def test_async_engine_sends_cases_and_analyzes_responses(self) -> None:
        async def scenario() -> list:
            async def handler(request: httpx.Request) -> httpx.Response:
                payload = request.url.path.rsplit("/", 1)[-1]
                return httpx.Response(
                    200 if payload == "good" else 401,
                    headers={"X-Test": "yes"},
                    text=f"result={payload}",
                    request=request,
                )

            transport = httpx.MockTransport(handler)
            config = FuzzConfig(workers=3, user_agent="TestAgent")
            analyzer = ResponseAnalyzer(AnalysisRules(match_patterns=["result="]))
            engine = FuzzEngine(config, analyzer, transport=transport)
            cases = generate_fuzz_cases(
                "GET /§FUZZ§ HTTP/1.1\nHost: example.test",
                FuzzStrategy.SNIPE,
                [["good", "bad", "other"]],
            )
            records = []
            stopped = await engine.run(cases, records.append)
            self.assertFalse(stopped)
            return records

        records = asyncio.run(scenario())
        self.assertEqual(len(records), 3)
        self.assertEqual({record.status_code for record in records}, {200, 401})
        self.assertTrue(all(record.matches == ["result="] for record in records))

    def test_engine_uses_real_loopback_http(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
                body = f"Welcome path={self.path}".encode()
                self.send_response(200 if self.path == "/good" else 404)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _format: str, *_args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        try:
            port = server.server_address[1]

            async def scenario() -> list:
                engine = FuzzEngine(
                    FuzzConfig(workers=2, timeout_seconds=2),
                    ResponseAnalyzer(AnalysisRules(match_patterns=["Welcome"])),
                )
                cases = generate_fuzz_cases(
                    f"GET /§FUZZ§ HTTP/1.1\nHost: 127.0.0.1:{port}",
                    FuzzStrategy.SNIPE,
                    [["good", "missing"]],
                )
                records = []
                await engine.run(cases, records.append)
                return records

            records = asyncio.run(scenario())
            self.assertEqual({record.status_code for record in records}, {200, 404})
            self.assertTrue(all(record.matches == ["Welcome"] for record in records))
            self.assertTrue(all(record.response_headers for record in records))
        finally:
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=2)

    def test_pre_requested_stop_cancels_fuzzing(self) -> None:
        async def scenario() -> bool:
            transport = httpx.MockTransport(lambda request: httpx.Response(200, request=request))
            stop_event = threading.Event()
            stop_event.set()
            engine = FuzzEngine(
                FuzzConfig(),
                ResponseAnalyzer(AnalysisRules()),
                stop_event,
                transport,
            )
            cases = generate_fuzz_cases(
                "GET /§X§ HTTP/1.1\nHost: example.test",
                FuzzStrategy.SNIPE,
                [["a"]],
            )
            return await engine.run(cases, lambda record: None)

        self.assertTrue(asyncio.run(scenario()))

    def test_stop_cancels_an_in_flight_request(self) -> None:
        async def scenario() -> tuple[bool, float, list]:
            async def slow_handler(request: httpx.Request) -> httpx.Response:
                await asyncio.sleep(10)
                return httpx.Response(200, request=request)

            stop_event = threading.Event()
            engine = FuzzEngine(
                FuzzConfig(workers=1, timeout_seconds=20),
                ResponseAnalyzer(AnalysisRules()),
                stop_event,
                httpx.MockTransport(slow_handler),
            )
            cases = generate_fuzz_cases(
                "GET /§X§ HTTP/1.1\nHost: example.test",
                FuzzStrategy.SNIPE,
                [["slow"]],
            )
            records = []

            async def stop_shortly() -> None:
                await asyncio.sleep(0.1)
                stop_event.set()

            stopper = asyncio.create_task(stop_shortly())
            started = time.perf_counter()
            stopped = await engine.run(cases, records.append)
            await stopper
            return stopped, time.perf_counter() - started, records

        stopped, elapsed, records = asyncio.run(scenario())
        self.assertTrue(stopped)
        self.assertLess(elapsed, 1.0)
        self.assertEqual(records, [])


if __name__ == "__main__":
    unittest.main()
