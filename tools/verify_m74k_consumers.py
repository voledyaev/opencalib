"""Verify M74K weighted correction and diagnostic monitor consumers, read-only."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from derive_c166fam import monitors, u16

ROOT = Path(__file__).resolve().parents[1]
SIGNATURES = [
    "e00926fc00803890f04cf054bcf5d4a01400e00bda04e0cdf0957cf4bcf55c197049f094bcf906f400801890b840a890d7403c00f6f92a00",
    "1b5af2f50efe1b4b02f50efe1b4a02f50cfef2f40efedb00",
    "9af801c00d048af802f08af802d08a4f02606f880d016e884a88f86f4af810fc",
    "9af823f0d7403c00f2f63604e00766f6feff6870e027d7503c00f6f6360474f73604d7403c00f2f63604e00c66f6fffe68c0d7403c00f6f63604e00c66f6fffd68c0d7403c00f6f63604",
    "e008e6f90080c0cc5c2cd7503c00c48c9000c49c920009c147fc10008df1",
    "e102e00ce6fd0080c02e5c2ed7503c00c4ce9000c4de9200092147f210008df1"
]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--headless', type=Path, required=True)
    p.add_argument('--project', type=Path, default=ROOT / 'ghidra_work/M74K_followup')
    p.add_argument('--project-name', default='audit')
    p.add_argument('--out', type=Path, default=ROOT / 'data/re/m74k_consumers')
    args = p.parse_args()
    results = {}
    for sw in ('I428RF09', 'I429RF02'):
        data = (ROOT / 'images/stock_public_c166' / (sw + '.bin')).read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        locations = []
        for n, signature in enumerate(SIGNATURES):
            raw = bytes.fromhex(signature)
            pattern = b''.join(b'.' if n == 0 and k in (22, 23) else re.escape(bytes([v])) for k, v in enumerate(raw))
            hits = [m.start() for m in re.finditer(pattern, data, re.S) if m.start() % 2 == 0]
            if n == 1:
                call = locations[0] + 20
                target = (data[call+1] << 16) | u16(data[call+2:call+4])
                hits = [hit for hit in hits if hit == target]
            if len(hits) != 1:
                raise ValueError(sw + ': signature not unique')
            locations.append(hits[0])
        if ((data[locations[0]+21] << 16) | u16(data[locations[0]+22:locations[0]+24])) != locations[1]:
            raise ValueError('unexpected multiply target')
        layout = monitors(data)
        index, rem = divmod(0xf0436 - layout['arr'], 2)
        if rem or not 0 <= index < layout['n']:
            raise ValueError('invalid monitor state index')
        codes = sorted({u16(data[t+2*index:t+2*index+2]) for t in layout['tables']} - {0xffff})
        command = [str(args.headless.resolve()), str(args.project.resolve()), args.project_name,
                   '-process', sw + '.bin', '-readOnly', '-noanalysis',
                   '-scriptPath', str(ROOT / 'tools/ghidra'),
                   '-postScript', 'VerifyImage.java', str(len(data)), sha,
                   '-postScript', 'ProbeMoveFlags.java',
                   '-postScript', 'ProbeAdaptationConsumers.java', *map(hex, locations),
                   '-postScript', 'ListAt.java']
        for location, count in zip(locations, (20, 8, 11, 24, 9, 11)):
            command.extend((hex(location), str(count)))
        proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
        output = proc.stdout + proc.stderr
        if (proc.returncode or 'ERROR' in output or 'RESULT 175/175 consumer cases passed' not in output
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
        results[sw] = {'software': sw, 'sha256': sha, 'probe_cases': 217,
                       'locations': dict(zip(('arithmetic', 'multiply_helper', 'monitor_predicate', 'monitor_tail', 'reset_loop_one', 'reset_loop_two'), locations)),
                       'monitor': {'state': 0xf0436, 'index': index, 'codes': [f'P{c:04X}' for c in codes]},
                       'signatures': SIGNATURES, 'records': records}
        print(sw + ': 217/217 passed', flush=True)
    args.out.mkdir(parents=True, exist_ok=True)
    for sw, result in results.items():
        (args.out / (sw + '.json')).write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
