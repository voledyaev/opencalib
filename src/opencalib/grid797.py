"""ROM operand binding for the factory-only 797 u8 grid sharing the proven axis writer."""
import hashlib
import re
import struct


FORMAT = "factory_797_separate_u8_2d"
AXIS_SHA = "bbbc3ab1de20c3afdc70b93642a32641008b8f6f8524c836aa6d4fa067ea92ee"
LOOKUP_SHA = "5a0f4658f62c0317268de25ac15135970933b32dcf045b1534cb72305a019d19"

# R12:R13 = axis offset/page, R14 = input, R15 = previous Q8. The
# return value is stored back to the same Q8 word consumed by the lookup.
AXIS_WRITE = re.compile(bytes.fromhex("e6fc") + b"(..)" + bytes.fromhex("e6fd") + b"(..)"
                        + bytes.fromhex("c2fe") + b".." + bytes.fromhex("d7403d00f2ff") + b"(..)"
                        + b"\xda(...)" + bytes.fromhex("d7403d00f6f4") + b"(..)", re.S)
LOOKUP_CALL = re.compile(bytes.fromhex("d7403d00f2f4") + b"(..)" + bytes.fromhex("8840d7403d00f2f5")
                         + b"(..)" + bytes.fromhex("8850e6fc") + b"(..)" + bytes.fromhex("e6fd")
                         + b"(..)" + bytes.fromhex("e6fe") + b"(..)" + bytes.fromhex("e6ff")
                         + b"(..)\xda(...)", re.S)


def pointer(offset, page):
    offset, page = int.from_bytes(offset, "little"), int.from_bytes(page, "little")
    if offset >= 0x4000 or page not in range(0x2c, 0x30):
        raise ValueError("неизвестный страничный указатель 797")
    return page * 0x4000 + offset


def helper(data, operand, size, digest):
    page, offset = struct.unpack("<BH", operand)
    at = page << 16 | offset
    if at & 1 or at + size > 0xb0000 or hashlib.sha256(data[at:at + size]).hexdigest() != digest:
        raise ValueError("не подтверждён интерполятор 797")
    return at


def binding(data, writer, consumer):
    if any(a < 0 or a & 1 or a + n > 0xb0000 for a, n in ((writer, 64), (consumer, 40))):
        raise ValueError("площадка вызова 797 вне кода")
    lookup = LOOKUP_CALL.fullmatch(data, consumer, consumer + 40)
    if not lookup:
        raise ValueError("не подтверждены аргументы таблицы 797")
    col_ram, row_ram, offset, page, stride_offset, stride_page, target = lookup.groups()
    lookup_at = helper(data, target, 116, LOOKUP_SHA)
    values, stride = pointer(offset, page), pointer(stride_offset, stride_page)
    counts = []
    for at, ram in ((writer, col_ram), (writer + 32, row_ram)):
        axis = AXIS_WRITE.fullmatch(data, at, at + 32)
        if not axis or axis[3] != ram or axis[5] != ram:
            raise ValueError("не подтверждена связь осей 797 через RAM")
        helper(data, axis[4], 130, AXIS_SHA)
        counts.append(pointer(axis[1], axis[2]))
    col, row = counts
    if stride != col or row_ram == col_ram:
        raise ValueError("не подтверждён шаг строки 797")
    for at, n in ((row, 13), (col, 17), (values, 192)):
        if not (0xb0000 <= at and at + n <= min(len(data), 0xb7800) and (at & 0x3fff) + n <= 0x4000):
            raise ValueError("диапазон данных 797 вне калибровок")
    if data[row] != 12 or data[col] != 16:
        raise ValueError("размеры таблицы 797 не совпадают с 12×16")
    return row, col, values, lookup_at
