"""Check markup against real factory firmware.

Apply three independent checks.

1. Stock values. For each function Index_X holds addresses and X_Stok the expected
bytes. Check them against the image. I444GI04 matched 256/256.

2. Checksum. Use opencalib.checksum with parameters derived from image code as the
editor does when saving.

3. Software identity. Compare the entry name with IDs inside the image and the native
checksum profile's canonical software value where available. Matching bytes and
checksums for another version cannot confirm the expected ID.

Factory images remain outside the repository. Store SHA-256 for each image so repeat
runs identify the exact files.
    uv run python tools/verify_markup.py <bin_dir> [--json result.json]
    uv run python tools/verify_markup.py <bin_dir> --merge

--merge writes the result into the verified field in data/source/markup_source.json.
Then tools/build_db.py rebuilds the database.
"""

import hashlib
import json
import os
import re
import struct
import sys

from opencalib import checksum, markup

DB = "data/source/markup_source.json"

# Pair addresses with expected stock values.
# stride counts Index_* addresses per value.
# 1 maps each byte address to one value.
# 2 maps adjacent addresses to the low and high bytes of a u16.
# fmt describes how the database stores expected values.
# "raw" stores numbers directly.
# "double" stores a byte array to decode as float64.
PAIRS = [
    ("Index_DK1", "DK1_stok", 1, "raw"),
    ("Index_DK2", "DK2_Stok", 1, "raw"),
    ("Index_MS", "MS_Stok", 1, "raw"),
    ("index_ADS", "ADS_On", 1, "raw"),
    ("Index_DZ", "DZ_Stok", 2, "raw"),
    ("Index_ADC_DZ", "ADC_DZ", 2, "double"),
]


def val(entry, field):
    """Unwrap ['type', value] pairs."""
    v = entry.get(field)
    if not isinstance(v, list) or len(v) != 2:
        return None
    return v[1]


def ident(data):
    """Extract ASCII strings from the identification block."""
    out, cur, start = [], bytearray(), None
    lo = 0x8A000 if len(data) > 0x8A100 else max(0, len(data) - 0x6000)
    for i in range(lo, min(lo + 0x400, len(data))):
        b = data[i]
        if 0x20 <= b < 0x7F:
            if start is None:
                start = i
            cur.append(b)
        else:
            if len(cur) >= 5:
                out.append(cur.decode("ascii", "replace"))
            cur, start = bytearray(), None
    return out


def _identity(data, path, expected, known_ids, canonical):
    """Accept only known software IDs. Arbitrary identification strings prove nothing."""
    known = markup.load().keys() if known_ids is None else known_ids
    known = sorted({s.upper() for s in known if isinstance(s, str)
                    and s and s.isascii() and not s.startswith("_")},
                   key=lambda s: (-len(s), s))
    found = []
    if known:
        pattern = re.compile(b"|".join(re.escape(s.encode("ascii")) for s in known))
        found = list(dict.fromkeys(m.group().decode("ascii") for m in pattern.finditer(data)))
    expected = expected.upper() if expected is not None else None
    filename_matches = (os.path.splitext(os.path.basename(path))[0].upper() == expected
                        if expected is not None else None)
    identity = {"expected": expected, "known_ids": found, "canonical": canonical,
                "filename_matches_expected": filename_matches, "matched": None,
                "reason": "not_requested"}
    if expected is None:
        return identity
    if canonical is not None and canonical != expected:
        reason = "canonical_mismatch"
    elif not filename_matches:
        reason = "filename_identity_mismatch"
    elif not found:
        reason = "no_known_ids"
    elif expected not in found:
        reason = "expected_id_not_found"
    elif canonical is None and found != [expected]:
        reason = "ambiguous_known_ids"
    else:
        reason = "matched"
    identity.update(matched=reason == "matched", reason=reason)
    return identity


def verify_one(path, entry, expected_software=None, known_ids=None):
    """Omitting expected_software retains the original byte-only check."""
    data = open(path, "rb").read()
    res = {"file": os.path.basename(path), "size": len(data),
           "sha256": hashlib.sha256(data).hexdigest(),
           "checks": {}, "total_ok": 0, "total": 0, "oob": 0}

    res["coverage"] = {}
    for idx_f, stok_f, stride, fmt in PAIRS:
        idxs, stok = val(entry, idx_f), val(entry, stok_f)
        c = {"ok": 0, "bad": 0, "oob": 0, "complete": False, "mismatches": []}
        res["coverage"][idx_f] = c
        if not isinstance(idxs, list) or not isinstance(stok, list) or not idxs or not stok:
            c["reason"] = "missing_values"
            continue
        if fmt == "double":
            if len(stok) % 8 or not all(isinstance(v, int) and 0 <= v <= 255 for v in stok):
                c["reason"] = "invalid_float64"
                continue
            stok = list(struct.unpack("<%dd" % (len(stok) // 8), bytes(stok)))
        complete_shape = len(idxs) == stride * len(stok)
        if not complete_shape:
            c["reason"] = "incomplete_pairs"
        for j, expected in enumerate(stok):
            group = idxs[j * stride:(j + 1) * stride]
            if len(group) != stride:
                continue
            ad = group[0]
            if (not all(isinstance(v, int) and v >= 0 for v in group)
                    or group != list(range(ad, ad + stride))
                    or ad + stride > len(data)):
                c["oob"] += 1
                c["mismatches"].append({"address": ad, "expected": expected,
                                        "actual": None, "width": stride,
                                        "reason": "outside_or_noncontiguous"})
                continue
            actual = int.from_bytes(data[ad:ad + stride], "little")
            c["ok" if actual == expected else "bad"] += 1
            if actual != expected:
                c["mismatches"].append({"address": ad, "expected": expected,
                                        "actual": actual, "width": stride})
        c["complete"] = complete_shape and c["ok"] == len(stok) and not c["bad"] and not c["oob"]
        res["checks"][idx_f] = {k: c[k] for k in ("ok", "bad", "oob")}
        res["total_ok"] += c["ok"]
        res["total"] += c["ok"] + c["bad"]
        res["oob"] += c["oob"]

    # Use the current algorithm with parameters derived from the image code.
    # Legacy cnt/CRC_offset fields cannot describe the current Params.
    canonical = None
    try:
        cs = checksum.find_params(data)
    except checksum.UnsupportedECU as error:
        res["csum"] = "unsupported"
        res["checksum_error"] = str(error)
    else:
        software = getattr(cs, "software", None)
        if isinstance(software, str) and software:
            canonical = software.upper()
        exp = checksum.expected(data, cs)
        cur = checksum.stored(data, cs)
        res["csum"] = "ok" if cur == exp else "mismatch"
        res["csum_calc"] = " ".join(f"{v:02X}" for v in exp)
        res["csum_file"] = " ".join(f"{v:02X}" for v in cur)

    res["identity"] = _identity(data, path, expected_software, known_ids, canonical)
    res["markup_full"] = (bool(res["total"]) and all(
        c["complete"] for c in res["coverage"].values())
        and res["identity"]["matched"] is not False)
    res["ident"] = ident(data)
    return res


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    folder = sys.argv[1]
    db = json.load(open(DB, encoding="utf-8"))
    out = {}
    known_ids = [key[3:] for key in db if key.startswith("ECU")]

    files = sorted(f for f in os.listdir(folder) if f.lower().endswith(".bin"))
    print(f"{'прошивка':<12} {'размер':>8} {'сверка':>12} {'КС':>10}  модель")
    print("-" * 78)

    for fn in files:
        fid = fn[:-4].upper()
        entry = db.get("ECU" + fid)
        if not entry:
            print(f"{fid:<12} {'':>8} {'нет класса':>12}")
            continue
        r = verify_one(os.path.join(folder, fn), entry, expected_software=fid, known_ids=known_ids)
        out[fid] = r
        sv = f"{r['total_ok']}/{r['total']}"
        if r["oob"]:
            sv += f" (+{r['oob']}вне)"
        model = next((s for s in r["ident"] if any(
            c in s for c in ("GRANTA", "KALINA", "SAMARA", "PRIORA", "NIVA", "21214",
                             "DATSUN", "LARGUS", "4X4"))), "")
        print(f"{fid:<12} {r['size']:>8} {sv:>12} {r.get('csum','-'):>10}  {model[:34]}")
        identity = r["identity"]
        if not identity["matched"]:
            print(f"  ID НЕ СОВПАЛ: {identity['reason']}; ожидается {fid}, "
                  f"канонический {identity['canonical'] or '-'}, "
                  f"найдены {', '.join(identity['known_ids']) or '-'}")

    if "--merge" in sys.argv:
        for fid, r in out.items():
            db["ECU" + fid]["verified"] = {
                "file": r["file"], "size": r["size"], "sha256": r["sha256"],
                "markup": f"{r['total_ok']}/{r['total']}",
                "markup_full": r["markup_full"],
                "identity": r["identity"],
                "coverage": r["coverage"],
                "checksum": r.get("csum"),
                "checksum_error": r.get("checksum_error"),
            }
        json.dump(db, open(DB, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
        print(f"\nрезультат записан в {DB}; пересоберите базу: tools/build_db.py")

    if "--json" in sys.argv:
        p = sys.argv[sys.argv.index("--json") + 1]
        json.dump(out, open(p, "w"), ensure_ascii=False, indent=1)
        print(f"\nзаписано: {p}")

    full = sum(1 for r in out.values() if r["markup_full"])
    csok = sum(1 for r in out.values() if r.get("csum") == "ok")
    print()
    print(f"проверено прошивок      : {len(out)}")
    print(f"разметка сошлась полностью: {full}")
    print(f"КС сошлась              : {csok}")
    print(f"ID не совпал            : {sum(r['identity']['matched'] is False for r in out.values())}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
