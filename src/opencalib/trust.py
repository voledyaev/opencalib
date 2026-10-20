"""Уровни доверия к разметке.

Инструмент показывает адреса, полученные разными путями, и путь этот
неравноценен. Уровень доверия -- часть данных, а не примечание в
документации: он влияет на то, что печатает CLI и что показывает GUI,
и на то, требуется ли явное подтверждение перед правкой.

    VERIFIED      сверено с заводским образом И подтверждено независимо
                  (собственный разбор кода прошивки дал тот же ответ)
    CHECKED       заявленные стоковые значения сверены с заводским образом
                  побайтово; назначение взято из разметки
    UNVERIFIED    адреса есть, на заводских образах не сверялись
    EXPERIMENTAL  структура найдена, назначение не доказано
    UNKNOWN       есть только список адресов: ни пары «сток -> отключить»,
                  ни подтверждённого назначения. Правка вслепую

Почему это отдельная сущность, а не булев флаг: разница между CHECKED и
VERIFIED -- ровно та, на которой мы дважды ошиблись. Адрес отсечки был
забракован, потому что «нет прямых ссылок» (доступ оказался вычисляемым),
и флаг ДК2 отброшен как спорный (оказался штатным). Оба раза правильным
ответом было «сверено, но независимо не подтверждено», а не «неверно».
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

# Короткая пометка для табличного вывода.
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
    UNVERIFIED: "адреса из разметки, на заводских образах не сверялись",
    EXPERIMENTAL: "структура найдена, назначение не доказано -- проверять на стенде",
    UNKNOWN: "только адреса; что меняется -- не установлено. Менять вслепую",
}

# Требуют явного --force перед записью.
NEEDS_CONFIRM = (UNVERIFIED, EXPERIMENTAL, UNKNOWN)


def rank(level: str) -> int:
    """Чем меньше, тем надёжнее. Неизвестный уровень -- в конец."""
    return ORDER.index(level) if level in ORDER else len(ORDER)


def worst(levels) -> str:
    """Наименее надёжный уровень из набора -- им и характеризуется целое."""
    levels = [x for x in levels if x]
    return max(levels, key=rank) if levels else UNVERIFIED


def needs_confirm(level: str) -> bool:
    return level in NEEDS_CONFIRM


def describe(level: str) -> str:
    return f"{LABEL.get(level, level)} -- {DESCRIPTION.get(level, '')}".rstrip(" -")
