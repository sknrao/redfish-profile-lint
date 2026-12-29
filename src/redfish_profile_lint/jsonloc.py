"""Strict JSON parsing with line numbers for every JSON Pointer."""

from __future__ import annotations

import bisect
import json
import re
from collections.abc import Iterable
from typing import Any

_WS = re.compile(r"[ \t\n\r]*")
_DECODER = json.JSONDecoder()


def escape(token: str | int) -> str:
    return str(token).replace("~", "~0").replace("/", "~1")


def encode(tokens: Iterable[str | int]) -> str:
    return "".join("/" + escape(t) for t in tokens)


def parse_pointer(pointer: str) -> list[str]:
    if not pointer:
        return []
    return [t.replace("~1", "/").replace("~0", "~") for t in pointer.split("/")[1:]]


def join(pointer: str, *tokens: str | int) -> str:
    return pointer + encode(tokens)


class DuplicateKeyError(ValueError):
    pass


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")


def _pairs(pairs: list[tuple[str, Any]]) -> dict:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise DuplicateKeyError(k)
        out[k] = v
    return out


def strict_loads(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_pairs, parse_constant=_reject_constant)


class Locator:
    """Maps JSON Pointers to 1-based line numbers in a valid JSON document."""

    def __init__(self, text: str):
        self.text = text
        self._starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.lines: dict[str, int] = {}
        self.duplicates: list[tuple[str, int]] = []
        self._value(self._skip(0), "", None)

    def line_at(self, pos: int) -> int:
        return bisect.bisect_right(self._starts, pos)

    def line(self, pointer: str) -> int:
        while pointer not in self.lines and pointer:
            pointer = pointer.rsplit("/", 1)[0]
        return self.lines.get(pointer, 1)

    def _skip(self, i: int) -> int:
        return _WS.match(self.text, i).end()

    def _value(self, i: int, ptr: str, key_pos: int | None) -> int:
        self.lines.setdefault(ptr, self.line_at(i if key_pos is None else key_pos))
        c = self.text[i]
        if c == "{":
            i = self._skip(i + 1)
            seen: set[str] = set()
            while self.text[i] != "}":
                kpos = i
                key, i = _DECODER.raw_decode(self.text, i)
                child = join(ptr, key)
                if key in seen:
                    self.duplicates.append((child, self.line_at(kpos)))
                seen.add(key)
                i = self._skip(self._skip(i) + 1)
                i = self._skip(self._value(i, child, kpos))
                if self.text[i] == ",":
                    i = self._skip(i + 1)
            return i + 1
        if c == "[":
            i = self._skip(i + 1)
            n = 0
            while self.text[i] != "]":
                i = self._skip(self._value(i, join(ptr, n), None))
                n += 1
                if self.text[i] == ",":
                    i = self._skip(i + 1)
            return i + 1
        return _DECODER.raw_decode(self.text, i)[1]
