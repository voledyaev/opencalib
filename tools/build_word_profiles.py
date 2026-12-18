"""Build reviewed extra word-checksum anchors from native audit evidence."""
import json
from pathlib import Path
import pprint
import hashlib
import struct

from opencalib.checksum_b120 import BOUNDS

ROOT = Path(__file__).resolve().parents[1]
REVIEWED = {
    "B120EQ16", "B174DT07", "B103ER12", "B174DT06", "B174DT05", "B174CT04",
    "B174CR03", "B173DR01", "B119DR02", "B103EQ12", "B104DQ17", "B104DR17",
    "B119DQ01", "B105DQ09", "B105DR09", "B105DR10", "B108DQ09", "B108DR09",
    "B109DR02", "B120ER16", "B120ER19", "B122HR01", "B122HR91", "22YC041S",
    "B114ER18", "B126ER02", "B102CR06", "B101CR01", "B101CR02", "B104CR01",
    "B104CR02", "22YB072S", "B11KSS01", "B13KSS02",
    "B174DR03", "B173CR03", "B114ER17", "B126ES01", "B103CU03", "B120ER17",
    "B133ER17", "B121ER17",
}


def main():
    manifest = json.loads((ROOT / "data/re/797_groups/guardmanifest_all.json").read_text())
    evidence = manifest["profiles"]
    assert manifest["summary"]["current_original_primary_cases"] == 200
    assert manifest["summary"]["current_selector_cases"] == 32
    assert manifest["summary"]["current_repaired_native_cases"] == 96
    assert manifest["summary"]["all_canonical_RAM_repairs_checked"] == 42
    profiles = {}
    for p in evidence:
        sw = p["software"]
        if sw not in REVIEWED:
            continue
        assert p["size"] == 0xD0000 and int(p["identifier_offset"], 16) == 0xB8337
        assert tuple((int(b["start"], 16), int(b["end"], 16)) for b in p["bounds"]) == BOUNDS
        assert p["algorithm_native_verified"] and p["full_function_bytes_equal_native_reference"]
        assert {a["role"] for a in p["full_function_anchors"]} == {"caller", "helper", "selector"}
        image = (ROOT / "images/stock_public_797" / (sw + ".bin")).read_bytes()
        assert len(image) == p["size"] and hashlib.sha256(image).hexdigest() == p["source_sha256"]
        assert image[0xB8337:0xB833F] == sw.encode("ascii")
        assert struct.unpack_from("<I", image, 0x1E0)[0] != 0
        matches = 0
        for index, (start, end) in enumerate(BOUNDS):
            a, b, total, inverse = struct.unpack_from("<4I", image, 0xB7800 + 16 * index)
            assert (a, b) == (start, end)
            actual = sum(w[0] for w in struct.iter_unpack("<H", image[a:b + 1])) & 0xFFFFFFFF
            matches += actual == total
            assert inverse == total ^ 0xFFFFFFFF
        assert matches == p["stored_matches"]
        assert bool(matches != 48) == bool(p["stock_mismatch_indices"])
        anchors = p["anchors"] + p["full_function_anchors"] + [p["startup_DPP_anchor"]]
        profiles[sw] = tuple(dict.fromkeys(
            (int(a["start"], 16), int(a["end_exclusive"], 16), a["sha256"]) for a in anchors))
        for start, end, digest in profiles[sw]:
            assert hashlib.sha256(image[start:end]).hexdigest() == digest
        assert len(profiles[sw]) >= 6
    assert set(profiles) == REVIEWED
    content = ('"""Audited additional 48-block profiles; built by tools/build_word_profiles.py."""\n\n'
               + "ADDITIONAL = " + pprint.pformat(profiles, sort_dicts=True, width=100) + "\n")
    (ROOT / "src/opencalib/word_profiles.py").write_text(content)
    print(f"Built {len(profiles)} reviewed canonical word-checksum profiles")


if __name__ == "__main__":
    main()
