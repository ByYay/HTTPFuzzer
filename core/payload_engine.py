from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from urllib.parse import quote

from models.entities import FuzzCase, FuzzStrategy


class PayloadError(ValueError):
    pass


class PayloadSource(Protocol):
    def __len__(self) -> int: ...

    def __iter__(self) -> Iterator[str]: ...


@dataclass(frozen=True, slots=True)
class PayloadFileInspection:
    path: str
    size_bytes: int
    modified_ns: int
    payload_count: int
    preview_text: str | None


@dataclass(frozen=True, slots=True)
class FilePayloadSource:
    """Restartable, lazy payload source backed by a local text file."""

    path: str
    payload_count: int

    def __len__(self) -> int:
        return self.payload_count

    def __iter__(self) -> Iterator[str]:
        try:
            with Path(self.path).open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    payload = line.rstrip("\r\n")
                    if payload != "":
                        yield payload
        except OSError as exc:
            raise PayloadError(f"Could not read wordlist {self.path!r}: {exc}") from exc


def inspect_payload_file(
    path: str | Path,
    preview_limit_bytes: int,
    cancelled: Callable[[], bool] | None = None,
) -> PayloadFileInspection:
    """Inspect a payload file without decoding large files into memory."""

    file_path = Path(path)
    try:
        metadata = file_path.stat()
        if metadata.st_size <= preview_limit_bytes:
            text = file_path.read_text(encoding="utf-8", errors="replace").rstrip("\r\n")
            payload_count = sum(
                1 for line in text.splitlines() if line.rstrip("\r") != ""
            )
            preview_text: str | None = text
        else:
            payload_count = 0
            with file_path.open("rb") as handle:
                for line_number, line in enumerate(handle, start=1):
                    if cancelled is not None and line_number % 4096 == 0 and cancelled():
                        raise InterruptedError("Payload file inspection was cancelled.")
                    if line.rstrip(b"\r\n") != b"":
                        payload_count += 1
            preview_text = None
    except OSError as exc:
        raise PayloadError(f"Could not load payloads from {str(file_path)!r}: {exc}") from exc

    return PayloadFileInspection(
        path=str(file_path.resolve()),
        size_bytes=metadata.st_size,
        modified_ns=metadata.st_mtime_ns,
        payload_count=payload_count,
        preview_text=preview_text,
    )


def extract_positions(raw_template: str) -> list[str]:
    if raw_template.count("§") % 2:
        raise PayloadError("Injection markers are unbalanced. Every § needs a closing §.")

    positions: list[str] = []
    inside = False
    current: list[str] = []
    for character in raw_template:
        if character == "§":
            if inside:
                positions.append("".join(current))
                current.clear()
            inside = not inside
        elif inside:
            current.append(character)
    return positions


def clear_markers(raw_template: str) -> str:
    return raw_template.replace("§", "")


def render_positions(raw_template: str, values: Sequence[str]) -> str:
    position_count = len(extract_positions(raw_template))
    if len(values) != position_count:
        raise PayloadError(f"Expected {position_count} position values, got {len(values)}.")

    output: list[str] = []
    value_index = 0
    inside = False
    for character in raw_template:
        if character == "§":
            if inside:
                output.append(values[value_index])
                value_index += 1
            inside = not inside
        elif not inside:
            output.append(character)
    return "".join(output)


def validate_payload_sets(
    strategy: FuzzStrategy,
    position_count: int,
    payload_sets: Sequence[PayloadSource],
) -> None:
    if position_count < 1:
        raise PayloadError("Add at least one injection position with § markers.")
    if not payload_sets or not payload_sets[0]:
        raise PayloadError("Payload set 1 is empty.")
    if strategy in (
        FuzzStrategy.SNIPE,
        FuzzStrategy.FORKSTRIKE,
        FuzzStrategy.CLUSTER_BLAST,
    ) and len(payload_sets) > 1:
        if len(payload_sets) < position_count:
            raise PayloadError(
                f"{strategy.value} needs one non-empty payload set per position "
                f"({position_count} required)."
            )
        for index in range(position_count):
            if not payload_sets[index]:
                raise PayloadError(
                    f"The payload set mapped to position {index + 1} is empty."
                )


def fuzz_case_count(
    strategy: FuzzStrategy,
    position_count: int,
    payload_sets: Sequence[PayloadSource],
) -> int:
    validate_payload_sets(strategy, position_count, payload_sets)
    if strategy == FuzzStrategy.SNIPE:
        if len(payload_sets) >= position_count:
            return sum(len(payload_sets[index]) for index in range(position_count))
        return position_count * len(payload_sets[0])
    if strategy == FuzzStrategy.BATTLE_RAM:
        return len(payload_sets[0])
    if strategy == FuzzStrategy.FORKSTRIKE:
        return min(len(payload_sets[index]) for index in range(position_count))

    total = 1
    for index in range(position_count):
        total *= len(payload_sets[index])
    return total


def generate_fuzz_cases(
    raw_template: str,
    strategy: FuzzStrategy,
    payload_sets: Sequence[PayloadSource],
    url_encode_payloads: bool = False,
) -> Iterator[FuzzCase]:
    originals = extract_positions(raw_template)
    validate_payload_sets(strategy, len(originals), payload_sets)
    sequence = 1

    if strategy == FuzzStrategy.SNIPE:
        for position_index in range(len(originals)):
            position_set = (
                payload_sets[position_index]
                if len(payload_sets) >= len(originals)
                else payload_sets[0]
            )
            for payload in position_set:
                values = list(originals)
                values[position_index] = _prepare_payload(payload, url_encode_payloads)
                yield FuzzCase(
                    sequence=sequence,
                    payload_label=f"P{position_index + 1}: {payload}",
                    payloads=(payload,),
                    raw_request=render_positions(raw_template, values),
                )
                sequence += 1
        return

    if strategy == FuzzStrategy.BATTLE_RAM:
        for payload in payload_sets[0]:
            rendered_payload = _prepare_payload(payload, url_encode_payloads)
            values = [rendered_payload] * len(originals)
            yield FuzzCase(
                sequence=sequence,
                payload_label=payload,
                payloads=tuple([payload] * len(originals)),
                raw_request=render_positions(raw_template, values),
            )
            sequence += 1
        return

    active_sets = payload_sets[: len(originals)]
    combinations = (
        zip(*active_sets)
        if strategy == FuzzStrategy.FORKSTRIKE
        else _lazy_product(active_sets)
    )
    for combination in combinations:
        values = tuple(combination)
        rendered_values = tuple(
            _prepare_payload(value, url_encode_payloads) for value in values
        )
        label = " | ".join(f"P{index + 1}: {value}" for index, value in enumerate(values))
        yield FuzzCase(
            sequence=sequence,
            payload_label=label,
            payloads=values,
            raw_request=render_positions(raw_template, rendered_values),
        )
        sequence += 1


def _prepare_payload(payload: str, url_encode: bool) -> str:
    return quote(payload, safe="") if url_encode else payload


def _lazy_product(payload_sets: Sequence[PayloadSource]) -> Iterator[tuple[str, ...]]:
    """Cartesian product that keeps restartable file sources out of memory."""

    if not payload_sets:
        yield ()
        return
    first, *remaining = payload_sets
    for value in first:
        for suffix in _lazy_product(remaining):
            yield (value, *suffix)
