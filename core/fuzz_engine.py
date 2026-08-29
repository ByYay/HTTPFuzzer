from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable, Iterator

import httpx

from core.request_parser import RequestParseError, parse_raw_request
from core.response_analyzer import ResponseAnalyzer
from models.entities import FuzzCase, FuzzConfig, ResponseRecord


ResultCallback = Callable[[ResponseRecord], None]


class FuzzEngine:
    def __init__(
        self,
        config: FuzzConfig,
        analyzer: ResponseAnalyzer,
        stop_event: threading.Event | None = None,
        transport: httpx.AsyncBaseTransport | httpx.BaseTransport | None = None,
    ) -> None:
        self.config = config
        self.analyzer = analyzer
        self.stop_event = stop_event or threading.Event()
        self.transport = transport
        self._rate_lock: asyncio.Lock | None = None
        self._next_request_at = 0.0

    async def run(
        self,
        cases: Iterator[FuzzCase],
        on_result: ResultCallback,
    ) -> bool:
        """Run fuzz cases. Returns True when stopped before normal completion."""
        self._rate_lock = asyncio.Lock()
        queue: asyncio.Queue[FuzzCase | None] = asyncio.Queue(
            maxsize=max(2, self.config.workers * 2)
        )
        client_kwargs: dict[str, object] = {
            "follow_redirects": self.config.follow_redirects,
            "verify": self.config.verify_tls,
            "trust_env": False,
        }
        if self.config.proxy.strip():
            client_kwargs["proxy"] = self.config.proxy.strip()
        if self.transport is not None:
            client_kwargs["transport"] = self.transport

        async with httpx.AsyncClient(**client_kwargs) as client:
            producer = asyncio.create_task(self._produce(cases, queue), name="case-producer")
            workers = [
                asyncio.create_task(self._consume(queue, client, on_result), name=f"worker-{i + 1}")
                for i in range(self.config.workers)
            ]
            tasks = [producer, *workers]
            while not all(task.done() for task in tasks):
                if self.stop_event.is_set():
                    for task in tasks:
                        if not task.done():
                            task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
                    return True
                failures = [
                    task.exception()
                    for task in tasks
                    if task.done() and not task.cancelled() and task.exception() is not None
                ]
                if failures:
                    for task in tasks:
                        if not task.done():
                            task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
                    raise failures[0]
                await asyncio.sleep(0.05)

            outcomes = await asyncio.gather(*tasks, return_exceptions=True)
            for outcome in outcomes:
                if isinstance(outcome, BaseException) and not isinstance(
                    outcome, asyncio.CancelledError
                ):
                    raise outcome
        return False

    async def _produce(
        self,
        cases: Iterator[FuzzCase],
        queue: asyncio.Queue[FuzzCase | None],
    ) -> None:
        for case in cases:
            if self.stop_event.is_set():
                break
            await queue.put(case)
        for _ in range(self.config.workers):
            await queue.put(None)

    async def _consume(
        self,
        queue: asyncio.Queue[FuzzCase | None],
        client: httpx.AsyncClient,
        on_result: ResultCallback,
    ) -> None:
        while True:
            case = await queue.get()
            try:
                if case is None or self.stop_event.is_set():
                    return
                record = await self._send_case(client, case)
                on_result(record)
            finally:
                queue.task_done()

    async def _send_case(
        self,
        client: httpx.AsyncClient,
        case: FuzzCase,
    ) -> ResponseRecord:
        started = time.perf_counter()
        try:
            parsed = parse_raw_request(case.raw_request, self.config.scheme_override)
        except RequestParseError as exc:
            return self._error_record(case, str(exc), started)

        headers = [
            (name, value)
            for name, value in parsed.headers
            if name.lower() not in {"content-length", "transfer-encoding"}
        ]
        if self.config.user_agent.strip():
            headers = [(name, value) for name, value in headers if name.lower() != "user-agent"]
            headers.append(("User-Agent", self.config.user_agent.strip()))

        last_error = "Request failed."
        for attempt in range(self.config.retry_count + 1):
            if self.stop_event.is_set():
                return self._error_record(case, "Fuzzing stopped.", started)
            await self._wait_for_rate_limit()
            try:
                response = await client.request(
                    method=parsed.method,
                    url=parsed.url,
                    headers=headers,
                    content=parsed.body.encode("utf-8"),
                    timeout=self.config.timeout_seconds,
                )
                elapsed_ms = (time.perf_counter() - started) * 1000
                body = response.text
                analysis = self.analyzer.analyze(body)
                response_headers = list(response.headers.multi_items())
                raw_response = _format_raw_response(response, response_headers, body)
                return ResponseRecord(
                    sequence=case.sequence,
                    payload_label=case.payload_label,
                    request_raw=case.raw_request,
                    status_code=response.status_code,
                    response_headers=response_headers,
                    response_body=body,
                    response_raw=raw_response,
                    length=len(response.content),
                    words=analysis.words,
                    lines=analysis.lines,
                    elapsed_ms=elapsed_ms,
                    matches=analysis.matches,
                    extractions=analysis.extractions,
                )
            except httpx.RequestError as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                if attempt < self.config.retry_count:
                    await asyncio.sleep(min(0.25 * (2**attempt), 2.0))

        return self._error_record(case, last_error, started)

    async def _wait_for_rate_limit(self) -> None:
        delay = self.config.delay_seconds
        if delay <= 0 or self._rate_lock is None:
            return
        async with self._rate_lock:
            now = time.monotonic()
            wait_seconds = self._next_request_at - now
            if wait_seconds > 0:
                await asyncio.sleep(wait_seconds)
                now = time.monotonic()
            self._next_request_at = now + delay

    def _error_record(
        self,
        case: FuzzCase,
        error: str,
        started: float,
    ) -> ResponseRecord:
        elapsed_ms = (time.perf_counter() - started) * 1000
        return ResponseRecord(
            sequence=case.sequence,
            payload_label=case.payload_label,
            request_raw=case.raw_request,
            status_code=None,
            response_headers=[],
            response_body=error,
            response_raw=error,
            length=0,
            words=0,
            lines=0,
            elapsed_ms=elapsed_ms,
            error=error,
        )


def _format_raw_response(
    response: httpx.Response,
    headers: list[tuple[str, str]],
    body: str,
) -> str:
    reason = response.reason_phrase or ""
    version = response.http_version.removeprefix("HTTP/")
    status_line = f"HTTP/{version} {response.status_code} {reason}".rstrip()
    header_lines = "\r\n".join(f"{name}: {value}" for name, value in headers)
    return f"{status_line}\r\n{header_lines}\r\n\r\n{body}"
