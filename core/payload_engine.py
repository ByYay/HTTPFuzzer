from __future__ import annotations

import itertools
from collections.abc import Iterator, Sequence
from urllib.parse import quote

from models.entities import FuzzCase, FuzzStrategy


class PayloadError(ValueError):
    pass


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
    payload_sets: Sequence[Sequence[str]],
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
    payload_sets: Sequence[Sequence[str]],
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
    payload_sets: Sequence[Sequence[str]],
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
        else itertools.product(*active_sets)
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
