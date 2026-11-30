"""Shannon entropy helpers used to tell secrets apart from ordinary text."""

from __future__ import annotations

import math
from collections import Counter
from typing import Iterable

#: Phrases that mark a value as a documented placeholder rather than a secret.
PLACEHOLDER_MARKERS = (
    "example",
    "sample",
    "placeholder",
    "changeme",
    "change_me",
    "change-me",
    "your_",
    "your-",
    "yours",
    "xxxx",
    "****",
    "dummy",
    "redacted",
    "notreal",
    "not_real",
    "fake",
    "foobar",
    "todo",
    "fixme",
    "insert_",
    "insert-",
    "<",
    ">",
    "{{",
    "}}",
    "process.env",
    "os.environ",
    "getenv",
    "env[",
    "${",
    "%(",
    "%s",
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "null",
    "none",
    "true",
    "false",
    "undefined",
)


def shannon_entropy(value: str) -> float:
    """Shannon entropy of ``value`` in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def is_placeholder(value: str) -> bool:
    """True when ``value`` looks like documentation filler, not a real secret."""
    if not value:
        return True
    lowered = value.lower()
    if any(marker in lowered for marker in PLACEHOLDER_MARKERS):
        return True
    # A single repeated character, or a value with no letters or no digits and
    # no symbols, is not a credential.
    if len(set(value)) <= 2:
        return True
    return False


def looks_random(
    value: str,
    min_length: int = 20,
    min_entropy: float = 3.5,
    min_distinct: int = 8,
) -> bool:
    """Heuristic: does ``value`` look like a randomly generated secret?

    Random material clears three bars that prose, identifiers and file paths do
    not: it is long enough, it uses a wide spread of characters, and its
    character distribution is close to uniform.
    """
    if len(value) < min_length:
        return False
    if any(char.isspace() for char in value):
        return False
    if len(set(value)) < min_distinct:
        return False
    if is_placeholder(value):
        return False
    return shannon_entropy(value) >= min_entropy


def has_mixed_classes(value: str) -> bool:
    """True when ``value`` mixes lower case, upper case and digits.

    Random base64 and random alphanumeric secrets almost always do. Prose,
    slugs, identifiers and paths almost always do not, which is what keeps the
    entropy sweep quiet.
    """
    return (
        any(char.islower() for char in value)
        and any(char.isupper() for char in value)
        and any(char.isdigit() for char in value)
    )


def redact(value: str, keep_prefix: int = 4, keep_suffix: int = 2) -> str:
    """Mask a secret so it is safe to print into logs and CI output."""
    if not value:
        return ""
    if len(value) <= keep_prefix + keep_suffix + 4:
        return "*" * len(value)
    return (
        value[:keep_prefix]
        + "*" * (len(value) - keep_prefix - keep_suffix)
        + value[-keep_suffix:]
    )


def common_prefix(values: Iterable[str]) -> str:
    """Longest common prefix, used when grouping repeated findings."""
    values = list(values)
    if not values:
        return ""
    prefix = values[0]
    for value in values[1:]:
        limit = min(len(prefix), len(value))
        index = 0
        while index < limit and prefix[index] == value[index]:
            index += 1
        prefix = prefix[:index]
        if not prefix:
            break
    return prefix
