"""Trust levels for firmware definitions.

The strength of the evidence varies by address. Store it with the data
so the CLI and GUI can display it and require confirmation when needed.

VERIFIED means the factory bytes match and independent firmware analysis
confirms the definition. CHECKED means the specified stock bytes match
the factory image and the role comes from the definition. UNVERIFIED
means the reference, its identity, its integrity or the original values
still need checking. EXPERIMENTAL identifies a structure whose purpose
remains unproven. UNKNOWN provides addresses alone, with neither a
confirmed purpose nor a verified pair of stock and disabled values.

Distinguishing CHECKED from VERIFIED avoids rejecting a valid field
when evidence is incomplete. A fuel cutoff address once appeared unused
because the code calculated its address indirectly. A downstream oxygen
sensor flag also proved to be a normal part of the edit set. In both
cases the bytes had matched before the independent confirmation.
"""

from __future__ import annotations

VERIFIED = "verified"
CHECKED = "checked"
UNVERIFIED = "unverified"
EXPERIMENTAL = "experimental"
UNKNOWN = "unknown"

ORDER = (VERIFIED, CHECKED, UNVERIFIED, EXPERIMENTAL, UNKNOWN)

LABEL = {
    VERIFIED: "подтверждено",
    CHECKED: "сверено",
    UNVERIFIED: "не проверено",
    EXPERIMENTAL: "гипотеза",
    UNKNOWN: "назначение неизвестно",
}

# Short marker for tabular output.
MARK = {
    VERIFIED: "++",
    CHECKED: "+",
    UNVERIFIED: "?",
    EXPERIMENTAL: "!",
    UNKNOWN: "!!",
}

DESCRIPTION = {
    VERIFIED: "сверено с заводским образом и подтверждено разбором прошивки",
    CHECKED: "стоковые значения сверены с заводским образом побайтово",
    UNVERIFIED: "полная сверка не завершена: принадлежность эталона, исходные значения или его целостность не подтверждены",
    EXPERIMENTAL: "структура найдена, назначение не доказано -- проверять на стенде",
    UNKNOWN: "адреса известны. Влияние правки на работу ЭБУ не установлено.",
}

# These levels require explicit --force before writing.
NEEDS_CONFIRM = (UNVERIFIED, EXPERIMENTAL, UNKNOWN)


def rank(level: str) -> int:
    """Rank stronger evidence first and unknown levels last."""
    return ORDER.index(level) if level in ORDER else len(ORDER)


def worst(levels) -> str:
    """Use the least trusted component to characterize the whole set."""
    levels = [x for x in levels if x]
    return max(levels, key=rank) if levels else UNVERIFIED


def needs_confirm(level: str) -> bool:
    return level in NEEDS_CONFIRM


def describe(level: str) -> str:
    return f"{LABEL.get(level, level)} -- {DESCRIPTION.get(level, '')}".rstrip(" -")
