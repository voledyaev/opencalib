"""Verify M74K adaptation RAM writes and remaining scalar consumers, read-only."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SIGNATURES = [
    "e00c4af8fcc048c02d1cf78e88a30d0ee009e6f60080c2fc88a35c2cd7503c00c49c9000c46c9200258f88a3f3fc88a347fc10009d02e1120d01e10249203de80d08d4c03e00d7503c00c49c9000c46c9200",
    "d7401d00f3f2fa3349218d099a000560d7403d00f2f96c000d03f09c0d01f096d7403d00f6f96800",
    "d7401d00f3fcfa3349c18d05d7403d00f2fc4a020d04d7403d00f2fc6800",
    "d7401d00f3f230359af102006f4f0d016e4fd7401d00f3f230354af1f80b",
    "d7401d0043fcf0368d026f880d016e884a88fc6f",
    "d7401d0043fc6e318d026f880d016e884a88fc6f",
    "d7401d00f3f48e31d7401d00f3f26e312124f061f12c9a880110e102f1c2",
    "d7403d00f3fe2a00d7401d0043fe9831fd02f12e0d04d7401d00f3f29831d7401d0043f26e319d02f1420d04d7401d00f3f46e31d7401d00f3f26e312124f071f12e9a880110e102f142c0c6c021e007f0c15cf15cf77c1c707cf6f70cfef6f10efe7b66f2f90efec4901400d7403d00f6f9b401"
]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--headless', type=Path, required=True)
    p.add_argument('--project', type=Path, default=ROOT / 'ghidra_work/M74K_followup')
    p.add_argument('--project-name', default='audit')
    p.add_argument('--out', type=Path, default=ROOT / 'data/re/m74k_storage')
    args = p.parse_args()
    results = {}
    for sw in ('I428RF09', 'I429RF02'):
        data = (ROOT / 'images/stock_public_c166' / (sw + '.bin')).read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        locations = []
        for signature in SIGNATURES:
            raw = bytes.fromhex(signature)
            hits = [m.start() for m in re.finditer(re.escape(raw), data) if m.start() % 2 == 0]
            if len(hits) != 1:
                raise ValueError(sw + ': signature not unique')
            locations.append(hits[0])
        command = [str(args.headless.resolve()), str(args.project.resolve()), args.project_name,
                   '-process', sw + '.bin', '-readOnly', '-noanalysis',
                   '-scriptPath', str(ROOT / 'tools/ghidra'),
                   '-postScript', 'VerifyImage.java', str(len(data)), sha,
                   '-postScript', 'ProbeMoveFlags.java',
                   '-postScript', 'ProbeAdaptationStorage.java', *map(hex, locations),
                   '-postScript', 'ListAt.java']
        for location, count in zip(locations, (29, 13, 8, 9, 7, 7, 8, 34)):
            command.extend((hex(location), str(count)))
        proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
        output = proc.stdout + proc.stderr
        if (proc.returncode or 'ERROR' in output or 'RESULT 3200/3200 storage/scalar cases passed' not in output
                or 'RESULT 42/42 move/PSW cases passed' not in output):
            raise RuntimeError(sw + ': failed probe\n' + '\n'.join(line for line in output.splitlines()
                               if any(x in line for x in ('ERROR', 'Exception', 'mismatch', '.java>')))[-6000:])
        records = [line.split('.java> ', 1)[1].split(' (GhidraScript)', 1)[0].rstrip()
                   for line in output.splitlines() if '.java> ' in line]
        for record in records:
            match = re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s', record)
            if match:
                address = int(match[1], 16)
                raw = bytes.fromhex(match[2])
                if data[address:address + len(raw)] != raw:
                    raise ValueError('listing differs from stock')
        results[sw] = {'software': sw, 'sha256': sha, 'probe_cases': 3242,
                       'locations': dict(zip(('storage', 'load_writer', 'load_selector', 'enable',
                                              'threshold_776f0', 'threshold_7716e', 'blend_denominator', 'blend'), locations)),
                       'signatures': SIGNATURES, 'records': records}
        print(sw + ': 3242/3242 passed', flush=True)
    args.out.mkdir(parents=True, exist_ok=True)
    for sw, result in results.items():
        (args.out / (sw + '.json')).write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
