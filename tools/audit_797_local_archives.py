"""Inventory loose and archived firmware in the two local projects.

RAR members are read by index and checked against their size and archive CRC.
The public report contains no dump bytes, private dump names or vehicle identifiers.
"""

import argparse
import io
import json
import os
import re
import stat
import subprocess
import tarfile
import tempfile
import zipfile
import zlib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_s8_u8_overlaps import load, near_binding, pointer_inventory, shapes
from audit_797_wrapper_relatives import (
    BODIES,
    FOLDER,
    ROOT,
    SIGNED_TESTS,
    analyze,
    digest,
    occurrences,
)
from verify_797_near_signed_grid import verify

RAW = {".bin", ".rom", ".ori", ".hex", ".s19", ".mot"}
SKIP = {".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache"}


def rar_members(path):
    info = subprocess.run(["lsar", "-json", str(path)], capture_output=True, check=True)
    counts = Counter()
    payloads = []
    for item in json.loads(info.stdout)["lsarContents"]:
        if item.get("XADIsDirectory"):
            continue
        name = Path(item["XADFileName"])
        extension = name.suffix.lower()
        counts[extension or "(none)"] += 1
        if extension in RAW:
            run = subprocess.run(
                ["unar", "-q", "-i", "-o", "-", str(path), str(item["XADIndex"])],
                capture_output=True,
                check=True,
            )
            data = run.stdout
            expected_crc = item.get("RARCRC32", item.get("RAR5CRC32"))
            if len(data) != item["XADFileSize"] or zlib.crc32(data) != expected_crc:
                raise ValueError(f"{path.name}: member length or CRC differs")
            payloads.append((name.name, data))
        elif extension not in {".txt", ".jpg", ".eep", ""} or (
            not extension and item["XADFileSize"] > 1024
        ):
            raise ValueError(f"{path.name}: unclassified archive member format {extension}")
    return counts, payloads


def package_members(name, data):
    # Python packages and application zips can contain nested standard libraries.
    if name.lower().endswith(".tar.gz"):
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            for item in archive:
                if item.isfile() and Path(item.name).suffix.lower() in RAW:
                    yield archive.extractfile(item).read()
        return
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for item in archive.infolist():
            p = Path(item.filename)
            if item.is_dir() or p.name.startswith("._") or stat.S_ISLNK(item.external_attr >> 16):
                continue
            if p.suffix.lower() in RAW:
                yield archive.read(item)
            elif p.suffix.lower() in {".whl", ".zip"}:
                yield from package_members(item.filename, archive.read(item))


def inspect_new(data, reference):
    helper_hits = {
        name: occurrences(data, reference[start:end]) for name, (start, end) in BODIES.items()
    }
    motif = [m.start() for m in SIGNED_TESTS.finditer(data) if m.start() % 2 == 0]
    # Only the targets of the three four-byte CALLS may vary.
    template = reference[0x231B6:0x231F0]
    chunks = [template[:15], template[18:35], template[38:51], template[54:]]
    wrapper = re.compile(b"...".join(map(re.escape, chunks)), re.DOTALL)
    hits = [m.start() for m in wrapper.finditer(data) if m.start() % 2 == 0]
    near = reference[0x22F9C:0x22FCE]
    near_chunks = [near[:13], near[16:31], near[34:45], near[48:]]
    near_form = re.compile(b"...".join(map(re.escape, near_chunks)), re.DOTALL)
    near_hits = [m.start() for m in near_form.finditer(data) if m.start() % 2 == 0]
    near_helpers = {
        name: occurrences(data, reference[start:end])
        for name, start, end in (
            ("s8", 0x21B9A, 0x21BD0),
            ("u8", 0x21B66, 0x21B9A),
            ("lookup", 0x2335A, 0x233B2),
        )
    }
    return {
        "helpers": helper_hits,
        "signed_compare_motifs": motif,
        "far_wrapper_shapes": hits,
        "near_helpers": near_helpers,
        "near_wrapper_shapes": near_hits,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--loader-dir", type=Path, required=True)
    parser.add_argument("--headless", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    roots = (("opencalib", ROOT), ("loader", args.loader_dir))
    if not (args.loader_dir / "stages/stage2mon.bin").is_file():
        raise ValueError("expected a loader checkout containing stages/stage2mon.bin")
    images = ROOT / "images"
    reference = (images / "stock_public_797/B120EQ16.bin").read_bytes()
    canonical = (images / "stock_public_797/B13KSS02.bin").read_bytes()
    m74 = (images / "stock_public/I444GI04.bin").read_bytes()
    known = {r[0] for r in load(FOLDER / "relatives.json")["corpus"]}
    stage_files = (args.loader_dir / "stages").glob("*.bin")
    stages = {digest(p.read_bytes()) for p in stage_files}
    loose = Counter()
    archived = Counter()
    package_blobs = Counter()
    packages = Counter()
    new = {}
    archives = []
    for project, root in roots:
        for base, directories, names in os.walk(root):
            directories[:] = sorted(d for d in directories if d not in SKIP)
            for name in sorted(names):
                p = Path(base) / name
                ext = p.suffix.lower()
                if ext in RAW:
                    data = p.read_bytes()
                    sha = digest(data)
                    if sha not in stages:
                        loose[sha] += 1
                        if sha not in known:
                            new[sha] = data
                elif ext == ".rar":
                    archives.append(p)
                elif ext in (".zip", ".whl") or name.lower().endswith(".tar.gz"):
                    packages[project] += 1
                    for data in package_members(name, p.read_bytes()):
                        sha = digest(data)
                        package_blobs[sha] += 1
                        if sha not in stages and sha not in known:
                            new[sha] = data
    members = Counter()
    extras = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        for archive, (counts, files) in zip(
            sorted(archives), pool.map(rar_members, sorted(archives)), strict=True
        ):
            members.update(counts)
            for name, data in files:
                sha = digest(data)
                archived[sha] += 1
                if sha not in known:
                    extras[sha] = [archive.name, name]
                    new[sha] = data
    if not known <= archived.keys() or len(known) != 213:
        raise ValueError("reviewed corpus or archive coverage changed")
    if package_blobs.keys() - stages:
        raise ValueError("new firmware inside a distribution package")
    public = []
    local = Counter()
    for sha, data in sorted(new.items()):
        signals = inspect_new(data, reference)
        matches = (
            any(signals["helpers"].values())
            or signals["signed_compare_motifs"]
            or signals["far_wrapper_shapes"]
            or signals["near_wrapper_shapes"]
            or any(signals["near_helpers"].values())
        )
        if sha not in extras:
            if matches:
                raise ValueError("a local dump has calibration-code anchors; classify separately")
            has_id = data[0x8A0B0:0x8A0B8] == b"I444GI04" and data[0x8A0E1:0x8A0E9] == b"I444GI04"
            local[
                "same_boot_and_two_software_ids"
                if has_id and data[:8192] == m74[:8192]
                else "unclassified_no_anchors"
            ] += 1
            continue
        if not all(len(x) == 1 for x in signals["helpers"].values()):
            raise ValueError("new archived image needs a different control")
        r = {"software": Path(extras[sha][1]).stem, "sha256": sha}
        candidates = [
            (a, pointer_inventory(data, a))
            for a, _, crossing in shapes(data)
            if crossing and data[a : a + 2] == bytes([5, 4])
        ]
        r["crossing_pointers"] = candidates
        near_binding(data, r, reference)
        with tempfile.TemporaryDirectory(prefix="797-archive-member-") as tmp:
            folder = Path(tmp)
            (folder / (r["software"] + ".bin")).write_bytes(data)
            native = verify(r, args.headless, folder)
            relative = analyze(data, reference, 0, signals["helpers"])
            (far,) = (c for c in relative["signed_consumers"] if c["kind"] == "inline_signed_2d")
            far_args = {
                "entry": far["entry"],
                "lookup_call": far["axis_call"] + 36,
                "helper_pair": [relative["helpers"]["s8"], relative["helpers"]["u8"]],
            }
            abi = verify(r, args.headless, folder, far_args)
        binding = r["near_s8_u8"]
        desc = binding["desc"]
        changed = Counter(
            i >> 16 for i, (a, b) in enumerate(zip(data, canonical, strict=True)) if a != b
        )
        public.append(
            {
                "source": extras[sha],
                "sha256": sha,
                "canonical_sha256": digest(canonical),
                "changed_bytes_per_64k_block": dict(sorted(changed.items())),
                "descriptor_and_cells_match": data[desc : desc + 31] == canonical[desc : desc + 31],
                "signatures": signals,
                "binding": binding,
                "native": native,
                "far_direct_entrances": far["entrances"],
                "abi_control": abi,
            }
        )
    (decoder,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    probes = [
        ROOT / "tools/ghidra" / name
        for name in (
            "Compare797SignedGridAbi.java",
            "Probe797NearSignedGrid.java",
            "Probe797Maps2d.java",
            "VerifyImage.java",
        )
    ]
    report = {
        "native_sha256": {p.name: digest(p.read_bytes()) for p in [decoder, *probes]},
        "baseline": len(known),
        "loose_copies": loose.total(),
        "loose_unique": len(loose),
        "rar_files": len(archives),
        "rar_member_types": dict(sorted(members.items())),
        "rar_unique_images": len(archived),
        "package_counts": dict(sorted(packages.items())),
        "distinct_packaged_stage_payloads": len(package_blobs),
        "loose_new": dict(sorted(local.items())),
        "new_archived": public,
    }
    path = FOLDER / "local_archives.json"
    if args.write:
        path.write_text(json.dumps(report, indent=2) + "\n")
    elif json.loads(path.read_bytes()) != json.loads(json.dumps(report)):
        raise ValueError("local corpus or archived evidence changed")
    print(
        f"{len(archived)} archived SHA, {len(public)} new; {sum(local.values())} additional loose SHA"
    )


if __name__ == "__main__":
    main()
