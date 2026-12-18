"""Replay the isolated M74K permission predicate and neutral-store probes."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--headless', type=Path, required=True)
    p.add_argument('--project', type=Path, default=ROOT / 'ghidra_work/M74K_followup')
    p.add_argument('--project-name', default='audit')
    p.add_argument('--out', type=Path, default=ROOT / 'data/re/m74k_permission')
    args = p.parse_args()
    signatures = [
        bytes.fromhex('46fc80003d198af801d00d168a0301f00d138af811f08af80fe08a5b01600d0c8a240a008a0008f08af801c00d059a0701500d026f880d016e884a88f86f4af802f14af80df2'),
        bytes.fromhex('3a02f81e'),
        bytes.fromhex('9af803e0e6f900800d22'),
        bytes.fromhex('d7403d00f6f9c400'),
        bytes.fromhex('d7403d00f2f9c4001b9cf2f60cfef2f90efe06f900401860f0d9f0e626fd008036feff7ffd04e6fdffffe00e0d07f0d9f0e6f09e7cfd7cfe5c1970d9f0cd'),
    ]
    results = {}
    for sw in ('I428RF09', 'I429RF02'):
        data = (ROOT / 'images/stock_public_c166' / (sw + '.bin')).read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        locations = []
        for signature in signatures:
            hits = [i for i in range(0, len(data), 2) if data.startswith(signature, i)]
            if len(hits) != 1:
                raise ValueError(f'{sw}: ambiguous signature {signature.hex()}')
            locations.append(hits[0])
        gate, store = locations[2:4]
        # The disabled branch skips the enabled path and lands at the EXTP/store.
        if gate + 10 + 2 * data[gate + 9] != store:
            raise ValueError('neutral branch destination changed')
        command = [str(args.headless.resolve()), str(args.project.resolve()), args.project_name,
                   '-process', sw + '.bin', '-readOnly', '-noanalysis',
                   '-scriptPath', str(ROOT / 'tools/ghidra'),
                   '-postScript', 'VerifyImage.java', str(len(data)), sha,
                   '-postScript', 'ProbeLambdaPermission.java', *map(hex, locations),
                   '-postScript', 'ListAt.java', hex(locations[0]), '22',
                   hex(locations[1]), '2', hex(gate), '3', hex(store), '2',
                   hex(locations[4]), '23']
        proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
        output = proc.stdout + proc.stderr
        if proc.returncode or 'ERROR' in output or 'RESULT 1066/1066 permission cases passed' not in output:
            raise RuntimeError(sw + ': failed probe\n' + output[-6000:])
        observations = [line.split('.java> ', 1)[1].split(' (GhidraScript)', 1)[0]
                        for line in output.splitlines() if '.java> ' in line]
        results[sw] = {'sha256': sha, 'language': 'C166:LE:16:default',
                       'locations': dict(zip(('predicate', 'inverse_permission', 'neutral_gate', 'neutral_store', 'multiply'), locations)),
                       'signatures': [s.hex() for s in signatures], 'probe_cases': 1066,
                       'observations': [v for v in observations if not v.startswith(('0', '==='))],
                       'listing': [v for v in observations if v.startswith(('0', '==='))]}
        print(sw + ': 1066/1066 passed', flush=True)
    args.out.mkdir(parents=True, exist_ok=True)
    for sw, result in results.items():
        (args.out / (sw + '.json')).write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
