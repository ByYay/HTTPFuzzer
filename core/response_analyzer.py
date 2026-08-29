from __future__ import annotations

import re
from dataclasses import dataclass

from models.entities import AnalysisRules


@dataclass(slots=True)
class AnalysisResult:
    words: int
    lines: int
    matches: list[str]
    extractions: list[str]


class RuleError(ValueError):
    pass


class ResponseAnalyzer:
    def __init__(self, rules: AnalysisRules) -> None:
        self.rules = rules
        flags = 0 if rules.case_sensitive else re.IGNORECASE
        try:
            self._match_regexes = (
                [(pattern, re.compile(pattern, flags)) for pattern in rules.match_patterns]
                if rules.match_as_regex
                else []
            )
            self._extraction_regexes = [
                (pattern, re.compile(pattern, flags)) for pattern in rules.extraction_patterns
            ]
        except re.error as exc:
            raise RuleError(f"Invalid regular expression: {exc}") from exc

    def analyze(self, body: str) -> AnalysisResult:
        words = len(re.findall(r"\S+", body))
        lines = len(body.splitlines()) if body else 0
        matches: list[str] = []

        if self.rules.match_as_regex:
            for pattern, expression in self._match_regexes:
                if expression.search(body):
                    matches.append(pattern)
        else:
            haystack = body if self.rules.case_sensitive else body.casefold()
            for pattern in self.rules.match_patterns:
                needle = pattern if self.rules.case_sensitive else pattern.casefold()
                if needle in haystack:
                    matches.append(pattern)

        if self.rules.invert_match and self.rules.match_patterns:
            matches = (
                []
                if matches
                else [f"Absent: {', '.join(self.rules.match_patterns)}"]
            )

        extractions: list[str] = []
        for pattern, expression in self._extraction_regexes:
            found = expression.findall(body)
            for value in found[:20]:
                if isinstance(value, tuple):
                    rendered = " | ".join(str(part) for part in value)
                else:
                    rendered = str(value)
                extractions.append(f"/{pattern}/ = {rendered}")

        return AnalysisResult(
            words=words,
            lines=lines,
            matches=matches,
            extractions=extractions,
        )
