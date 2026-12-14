"""Read local nginx excerpts without resolving includes or evaluating variables."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from hashlib import sha256


@dataclass
class Block:
    name: str = ""
    line: int = 1
    target: str = ""
    parent: Block | None = None
    directives: list[tuple[str, list[str], int]] = field(default_factory=list)

    upload: bool = False

    def has(self, key: str) -> bool:
        return any(k == key for k, _, _ in self.directives) or bool(self.parent and self.parent.has(key))


def _tokens(text: str) -> Iterator[tuple[str, int, bool]]:
    word: list[str] = []
    line = start = 1
    comment = escaped = False
    quote = ""
    variable = False
    for char in text + "\n":
        if comment:
            comment = char != "\n"
        elif escaped:
            word.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif quote:
            if char == quote:
                quote = ""
            else:
                word.append(char)
        elif char in "\"'":
            if not word:
                start = line
            quote = char
        elif char == "{" and word and word[-1] == "$":
            word.append(char)
            variable = True
        elif variable and char == "}":
            word.append(char)
            variable = False
        elif char.isspace() or char in ";{}#":
            if word:
                yield "".join(word), start, False
                word.clear()
            comment = char == "#"
            if char in ";{}":
                yield char, line, True
        else:
            if not word:
                start = line
            word.append(char)
        line += int(char == "\n")
    if quote:
        raise ValueError(f"unclosed quote at line {line - 1}")


def parse_blocks(text: str) -> list[Block]:
    current = Block()
    blocks = [current]
    words: list[str] = []
    counts: dict[tuple[str, str], int] = {}
    line = 1
    for token, number, delimiter in _tokens(text):
        if not delimiter:
            if not words:
                line = number
            words.append(token)
            continue
        if token == "}":
            if words or current.parent is None:
                raise ValueError(f"unexpected closing brace at line {number}")
            current = current.parent
        elif token == "{" and words:
            name = words[0].lower()
            label = sha256(" ".join(words).encode()).hexdigest()[:12]
            key = current.target, label
            counts[key] = counts.get(key, 0) + 1
            if len(current.target) > 1024:
                raise ValueError("nginx block nesting limit exceeded")
            target = f"{current.target}/{label}-{counts[key]}"
            current = Block(name, line, target, current)
            current.upload = name == "location" and any("upload" in path.lower() for path in words[1:])
            blocks.append(current)
        elif token == ";" and words:
            current.directives.append((words[0].lower(), words[1:], line))
        else:
            raise ValueError(f"invalid directive at line {number}")
        words = []
    if current.parent or words:
        raise ValueError(f"incomplete nginx directive or block near line {line}")
    return blocks
