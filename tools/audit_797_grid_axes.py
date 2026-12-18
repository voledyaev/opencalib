"""Join 797 literal lookup arguments to decoded Q8 writer/axis operands in the same ROM."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import struct

from audit_797_grid_calls import FOLDER, ROOT, far, sha

# B120EQ16 reference bodies, ending immediately after the final RETS.
# Other images must contain each complete body exactly once.
HELPERS = {
    # start: (exclusive end, near/far, width of count and points, previous Q8 argument)
    0x21e06: (0x21e3e, False, 1, False),
    0x21efa: (0x21f40, True, 1, False),
    0x21f86: (0x21fd4, True, 2, False),
    0x22022: (0x2208e, False, 1, True),
    0x220fa: (0x22178, False, 2, True),
    0x221f6: (0x22278, True, 1, True),
    0x222fe: (0x22392, True, 2, True),
}
DPP = (0x2e, 0x2f, 0x3c, 3)
STARTUP = bytes.fromhex('e6002e00e6012f00e6023c00e6030300')
EXT = bytes.fromhex('d7403d00')
CAL = (0xb0000, 0xb7800), (0xb7b00, 0xc0000)
MOV_OFFSET = bytes.fromhex('e6fc')
MOV_PAGE = bytes.fromhex('e6fd')
RESULT = re.compile(b'(' + re.escape(EXT) + b')?' + bytes.fromhex('f6f4') + b'(..)', re.S)


def u16(raw):
    return int.from_bytes(raw, 'little')


def near(off):
    return (DPP[off >> 14] << 14) + (off & 0x3fff)


def ram(raw, ext):
    off = u16(raw)
    if ext and off >= 0x4000:
        raise ValueError("noncanonical EXTP offset")
    return 0xf4000 + off if ext else near(off)


def allowed(start, size):
    return (size > 0 and any(lo <= start and start + size <= hi for lo, hi in CAL)
            and (start & 0x3fff) + size <= 0x4000)


def calls(d, target):
    signature = struct.pack('<BBH', 0xda, target >> 16, target & 65535)
    return [hit.start() for hit in re.finditer(re.escape(signature), d[:0xb0000])
            if hit.start() % 2 == 0]


def q8_stack_arg(d, end):
    """Decode a word load followed by a push of that same register."""
    if end < 6 or d[end - 2] != 0x88:
        return
    reg = d[end - 1] >> 4
    if d[end - 1] & 15 or d[end - 6:end - 4] != bytes((0xf2, 0xf0 + reg)):
        return
    ext = d[end - 10:end - 6] == EXT
    return end - (10 if ext else 6), ram(d[end - 4:end - 2], ext)


def axis_writer(d, call, is_far, width, cached):
    # Complete operand run: MOV R12,#offset; optional MOV R13,#page;
    # numeric input (from direct RAM or prior result); optional old Q8; CALLS; store R4.
    store = RESULT.match(d, call + 4)
    if not store:
        return
    dest = ram(store[2], bool(store[1]))
    input_reg = 14 if is_far else 13
    end = call
    if cached:
        prev = 15 if is_far else 14
        if d[end - 4:end - 2] != bytes((0xf2, 0xf0 + prev)):
            return
        ext = d[end - 8:end - 4] == EXT
        if ram(d[end - 2:end], ext) != dest:
            return
        end -= 8 if ext else 4
    # Unsigned byte-to-word or word load. MOVBZ Rx,RL4 also occurs
    # after an arithmetic expression; the hardware input itself is outside this audit.
    if d[end - 2:end] == bytes((0xc0, 0x80 + input_reg)):
        end -= 2
    elif d[end - 4:end - 2] in (bytes((0xc2, 0xf0 + input_reg)), bytes((0xf2, 0xf0 + input_reg))):
        end -= 8 if d[end - 8:end - 4] == EXT else 4
    else:
        return
    if is_far:
        if d[end - 8:end - 6] != MOV_OFFSET or d[end - 4:end - 2] != MOV_PAGE:
            return
        offset, page = u16(d[end - 6:end - 4]), u16(d[end - 2:end])
        if offset >= 0x4000 or not 0x2c <= page <= 0x2f:
            return
        addr = (page << 14) + offset
    else:
        if d[end - 4:end - 2] != MOV_OFFSET:
            return
        addr = near(u16(d[end - 2:end]))
    if not allowed(addr, width):
        return
    n = u16(d[addr:addr + width])
    if not 2 <= n <= 255 or not allowed(addr, (n + 1) * width):
        return
    points = struct.unpack_from(f"<{n}{'B' if width == 1 else 'H'}", d, addr + width)
    if any(a >= b for a, b in zip(points, points[1:])):
        return
    return dest, (addr, width, n)


def writers(d, reference):
    by_ram = defaultdict(lambda: defaultdict(list))
    for original, (end, is_far, width, cached) in HELPERS.items():
        body = reference[original:end]
        start = d.find(body, 0, 0xb0000)
        if start < 0 or start % 2 or d.find(body, start + 1, 0xb0000) >= 0:
            raise ValueError(f"unresolved helper {original:x}")
        for call in calls(d, start):
            item = axis_writer(d, call, is_far, width, cached)
            if item:
                target, axis = item
                by_ram[target][axis].append((call, start))
    return by_ram


def literal_arguments(d, call):
    args = d[call - 16:call]
    if any(args[i:i + 2] != bytes((0xe6, 0xfc + i // 4)) for i in (0, 4, 8, 12)):
        return
    values, stride = far(args, 2), far(args, 10)
    if values is not None and stride is not None:
        return values, stride


def classify(d, call, by_ram, values, stride):
    """Stack top supplies row Q8, next word supplies column Q8."""
    row = q8_stack_arg(d, call - 16)
    col = q8_stack_arg(d, row[0]) if row else None
    if not col:
        return "stack_args", ()
    rows, columns = by_ram[row[1]], by_ram[col[1]]
    if len(rows) != 1 or len(columns) != 1:
        return "axis_source", ()
    (row_addr, row_width, n_rows), = rows
    (col_addr, col_width, n_cols), = columns
    if col_addr != stride or d[stride] != n_cols or not allowed(values, n_rows * n_cols):
        return "stride_or_bounds", ()
    layout = (values, n_rows, n_cols, row_addr, row_width, col_addr, col_width)
    evidence = [call, row[1], col[1], rows[(row_addr, row_width, n_rows)],
                columns[(col_addr, col_width, n_cols)]]
    return layout, evidence


# Full-address memory destinations in the C166 decoder. Include either byte
# of each cache word; the two MOV from [Rwm] opcodes require a zero low nibble.
WORD_STORES = {0x04, 0x14, 0x24, 0x34, 0x54, 0x64, 0x74, 0x94, 0xc5, 0xd5, 0xf6}
BYTE_STORES = {0x05, 0x15, 0x25, 0x35, 0x55, 0x65, 0x75, 0xb4, 0xf7}
STORE_PATTERN = re.compile(b"(?=([" + bytes(sorted(WORD_STORES | BYTE_STORES)) + b"]...))", re.S)
FOUR_BYTE_PREFIXES = {0xe4, 0xf3, 0xf4, 0xda, 0xf6, 0xea}


def extension_may_reach(d, at):
    # A four-instruction extension can span at most three intervening
    # four-byte instructions. This deliberately permits false prefix hits.
    for pos in range(max(0, at - 16), at, 2):
        if d[pos] not in (0xd7, 0xdc):
            continue
        size = 4 if d[pos] == 0xd7 else 2
        remaining = (d[pos + 1] >> 4) & 3
        if 0 <= at - pos - size <= 4 * remaining:
            return True
    return False


def possible_direct_entries(d, positions):
    # Count an encoded direct transfer even when its source is itself an
    # unconfirmed instruction boundary. Exclude computed jumps and returns.
    entries = defaultdict(list)
    if not positions:
        return entries
    for at in range(0, 0xb0000 - 3, 2):
        op, arg = d[at], d[at + 1]
        if op in (0xda, 0xfa):
            dest = (arg << 16) | u16(d[at + 2:at + 4])
        elif op in (0xca, 0xea) and not arg & 14:
            dest = (at & 0xff0000) | u16(d[at + 2:at + 4])
        elif (op & 15) == 13 or op == 0xbb:
            dest = at + 2 + 2 * (arg - 256 if arg >= 128 else arg)
        elif op in (0x8a, 0x9a, 0xaa, 0xba) and not d[at + 3] & 15:
            rel = d[at + 2]
            dest = at + 4 + 2 * (rel - 256 if rel >= 128 else rel)
        else:
            continue
        if dest in positions:
            entries[dest].append(at)
    return entries


def direct_stores(d, groups):
    proved = defaultdict(set)
    for entries in groups.values():
        for _, row_ram, col_ram, row_w, col_w in entries:
            for addr, writers_here in ((row_ram, row_w), (col_ram, col_w)):
                for site, _ in writers_here:
                    put = site + 4
                    if d[put:put + 4] == EXT:
                        put += 4
                    proved[addr].add(put)
    seen = defaultdict(set)
    extra = []
    for hit in STORE_PATTERN.finditer(d[:0xb0000]):
        at = hit.start()
        op = d[at]
        if at % 2 or (op in (0x94, 0xb4) and d[at + 1] & 15):
            continue
        raw = d[at + 2:at + 4]
        ext = d[at - 4:at] == EXT
        if ext and u16(raw) >= 0x4000:
            continue
        dest = ram(raw, ext)
        cache = dest & ~1
        if cache not in proved or (op in WORD_STORES and dest % 2):
            continue
        if at in proved[cache]:
            seen[cache].add(at)
        else:
            # The same word can be the immediate/offset of a four-byte
            # instruction immediately before it. Neither decode proves entry.
            preceding = d[at - 2]
            overlaps = preceding in FOUR_BYTE_PREFIXES and (preceding != 0xea or not (d[at - 1] & 14))
            extra.append([cache, dest, at, op, preceding, overlaps])
    if seen != proved:
        raise ValueError("missing a proven direct Q8 store")
    entries = possible_direct_entries(d, {hit[2] for hit in extra})
    for hit in extra:
        at = hit[2]
        hit.extend([extension_may_reach(d, at), entries.get(at, [])])
    return sum(map(len, proved.values())), extra


def negative_controls(d, ref, by_ram, groups):
    layout, entries = next((k, v) for k, v in groups.items() if k[3] != k[5])
    values, _, _, row_axis, row_width, column_axis, _ = layout
    call, _, _, _, column_writers = entries[0]
    row = q8_stack_arg(d, call - 16)
    col = q8_stack_arg(d, row[0])
    if classify(d, call, by_ram, values, column_axis)[0] != layout or not col:
        raise ValueError("baseline control differs")
    # Change the stride pointer, the last push register and the calibration
    # boundary independently. The unmodified evidence remains the control.
    changed = bytearray(d)
    changed[call - 6] ^= 1
    if classify(changed, call, by_ram, *literal_arguments(changed, call))[0] != "stride_or_bounds":
        raise ValueError("unbound stride accepted")
    changed = bytearray(d)
    changed[call - 17] ^= 0x10
    if classify(changed, call, by_ram, values, column_axis)[0] != "stack_args":
        raise ValueError("different argument register accepted")
    if classify(d, call, by_ram, 0xb77ff, column_axis)[0] != "stride_or_bounds":
        raise ValueError("array crossing calibration boundary accepted")
    # Multiple return sites may write this cache. Remove the binding at
    # every such site before checking that the cache can no longer supply it.
    changed = bytearray(d)
    for site, _ in column_writers:
        store = RESULT.match(d, site + 4)
        changed[store.start(2)] ^= 2
    if classify(changed, call, writers(changed, ref), values, column_axis)[0] != "axis_source":
        raise ValueError("missing column producer accepted")
    changed = bytearray(d)
    changed[row_axis:row_axis + row_width] = bytes(row_width)
    if classify(changed, call, writers(changed, ref), values, column_axis)[0] != "axis_source":
        raise ValueError("zero-sized axis accepted")
    return 5


def audit(d, r, ref, published):
    if sha(d) != r['source_sha256'] or d[0x258:0x268] != STARTUP:
        raise ValueError("factory image or startup DPPs differ")
    target = r['lookup_helper']
    if sha(d[target:target + 116]) != r['lookup_helper_sha256']:
        raise ValueError("lookup bytes differ")
    by_ram = writers(d, ref)
    groups, other = defaultdict(list), defaultdict(list)
    for call in calls(d, target):
        args = literal_arguments(d, call)
        if call in published or not args:
            continue
        layout, evidence = classify(d, call, by_ram, *args)
        if not evidence:
            other[layout].append((call, *args))
        else:
            groups[layout].append(evidence)
    n_store, possible = direct_stores(d, groups)
    return dict(software=r['software'], sha256=r['source_sha256'],
                groups=[[*key, sites] for key, sites in sorted(groups.items())], unresolved=dict(other),
                direct_cache_stores=n_store, other_possible_stores=possible,
                negative_controls=negative_controls(d, ref, by_ram, groups))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    refs = json.loads((FOLDER / "layout_manifest.json").read_bytes())["profiles"]
    siblings = {e["software"]: e for e in json.loads((FOLDER / "shared_axes.json").read_bytes())}
    reference = (args.images / "B120EQ16.bin").read_bytes()
    reference_row = next(r for r in refs if r["software"] == "B120EQ16")
    if sha(reference) != reference_row["source_sha256"]:
        raise ValueError("factory ABI reference differs")
    rows, totals = [], Counter()
    for r in refs:
        sibling = siblings[r["software"]]
        published = {r["consumer"] + 36, sibling["consumer"] + 36}
        image = args.images / (r["software"] + ".bin")
        row = audit(image.read_bytes(), r, reference, published)
        groups = row["groups"]
        n_sites = sum(len(g[-1]) for g in groups)
        unresolved = sum(map(len, row["unresolved"].values()))
        if n_sites + unresolved != sibling["literal_pairs"] - 2:
            raise ValueError(f"{image.name}: literal inventory differs")
        if len(groups) != len({g[0] for g in groups}):
            raise ValueError(f"{image.name}: the same array has different dimensions/axes")
        totals.update(sites=n_sites, unique=len(groups), unresolved=unresolved,
                      other_possible_stores=len(row["other_possible_stores"]),
                      direct_cache_stores=row["direct_cache_stores"],
                      negative_controls=row["negative_controls"])
        rows.append(row)
    path = ROOT / "data/re/797_grid_axes/bindings.json"
    text = json.dumps(rows, separators=(",", ":")) + "\n"
    if args.write:
        path.write_text(text)
    elif path.read_text() != text:
        raise SystemExit("inventory differs")
    for key, value in totals.items():
        print(f"{key}: {value}")


if __name__ == "__main__":
    main()
