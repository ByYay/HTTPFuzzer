from __future__ import annotations

import re
from http.cookies import SimpleCookie
from urllib.parse import urlsplit

from models.entities import ParsedRequest


class RequestParseError(ValueError):
    """Raised when the raw request cannot be turned into an HTTP request."""


_REQUEST_LINE = re.compile(r"^(?P<method>\S+)\s+(?P<target>\S+)\s+HTTP/(?P<version>\d(?:\.\d)?)$")


def normalize_newlines(value: str) -> str:
    return value.replace("\r\n", "\n").replace("\r", "\n")


def parse_raw_request(raw_request: str, scheme_override: str | None = None) -> ParsedRequest:
    raw_request = normalize_newlines(raw_request).lstrip("\ufeff")
    head, separator, body = raw_request.partition("\n\n")
    lines = head.split("\n")
    if not lines or not lines[0].strip():
        raise RequestParseError("Request line is missing.")

    request_line = _REQUEST_LINE.match(lines[0].strip())
    if not request_line:
        raise RequestParseError("First line must look like: METHOD /path HTTP/1.1")

    headers: list[tuple[str, str]] = []
    for line_number, line in enumerate(lines[1:], start=2):
        if not line:
            continue
        if line[0] in " \t":
            if not headers:
                raise RequestParseError(f"Invalid folded header on line {line_number}.")
            name, previous = headers[-1]
            headers[-1] = (name, f"{previous} {line.strip()}")
            continue
        if ":" not in line:
            raise RequestParseError(f"Invalid header on line {line_number}: {line!r}")
        name, value = line.split(":", 1)
        name = name.strip()
        if not name or any(char.isspace() for char in name):
            raise RequestParseError(f"Invalid header name on line {line_number}.")
        headers.append((name, value.strip()))

    method = request_line.group("method").upper()
    target = request_line.group("target")
    version = request_line.group("version")
    url = _build_url(target, headers, scheme_override)
    cookies = _parse_cookies(headers)

    return ParsedRequest(
        method=method,
        target=target,
        http_version=version,
        headers=headers,
        body=body if separator else "",
        url=url,
        cookies=cookies,
    )


def _build_url(
    target: str,
    headers: list[tuple[str, str]],
    scheme_override: str | None,
) -> str:
    if target.lower().startswith(("http://", "https://")):
        if scheme_override:
            parsed = urlsplit(target)
            return parsed._replace(scheme=scheme_override).geturl()
        return target

    host = next((value for name, value in headers if name.lower() == "host"), "")
    if not host:
        raise RequestParseError("A Host header is required for a relative request target.")
    if target == "*":
        target = "/"
    elif not target.startswith("/"):
        target = f"/{target}"

    scheme = scheme_override or _infer_scheme(host)
    return f"{scheme}://{host}{target}"


def _infer_scheme(host: str) -> str:
    host_without_brackets = host.rsplit("@", 1)[-1]
    if host_without_brackets.endswith(":443"):
        return "https"
    return "http"


def _parse_cookies(headers: list[tuple[str, str]]) -> dict[str, str]:
    cookie_values = [value for name, value in headers if name.lower() == "cookie"]
    cookies: dict[str, str] = {}
    for value in cookie_values:
        parsed = SimpleCookie()
        try:
            parsed.load(value)
        except Exception:
            continue
        cookies.update({name: morsel.value for name, morsel in parsed.items()})
    return cookies
