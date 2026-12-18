"""Replay isolated controller/adaptation gates on both unchanged M74K images."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--headless', type=Path, required=True)
    p.add_argument('--project', type=Path, default=ROOT / 'ghidra_work/M74K_followup')
    p.add_argument('--project-name', default='audit')
    p.add_argument('--out', type=Path, default=ROOT / 'data/re/m74k_adaptation')
    args = p.parse_args()
    fixed = [bytes.fromhex(s) for s in (
        'd7403d0043f832018d108af80ef09a0b02d08a0c0a108a0c08008a0201100d059a0201000d026f880d016e884a88f8684af8378b',
        '8a0602f0ea0044b28af80290ea003ab2f089d4700e002087f0c89a880110e00cf08c0d07f0c9d4800e0000c80d02f2fcfaa39a0708209a070410bc16a8c020c60d03f0c90d01f08cd7403d00f6fcc600',
        '9af807c0d7403d00f2f9c600c49006000d04e6f90080c4900600',
        'd7403d00f2f9c600e00626f900803860c49004009a0c01e00d01e009d7403d00f6f9a201',
        '9a2f11809af80fc09af80d80d7401d00c2f66d3142f684a3ed029f5e0d07248f84a39e5e0d039e5ef68e84a3',
        '8a2f11809af80fc09af80d80d7401d00c2fc6d3142fc86a3ed02af5e0d07248f86a3ae5e0d03ae5ef68e86a3',
        'd7403d0042f468009d026f880d016e884a88f86e4af806e5',
        'd7403d0042f468009d02e1120d01e10249202d0df3f24ea3d7401d0043f2ed308d02ef5b0d07258f4ea3ee5b0d03ee5bf78e4ea34a5b03e59a5b07e08af801d00d049af802c06f880d016e884a88f86d4af806d3',
        '46fc80003d198af801d00d168a0301f00d138af811f08af80fe08a5b01600d0c8a240a008a0008f08af801c00d059a0701500d026f880d016e884a88f86f4af802f14af80df2',
        '9a1e1360d7403c00c2fc190f5c8ce6fd8f021bcdf2f60cfef2fc0efef2fe0cfed7403d00f6fe22010d04d7403d00f6f62201',
        'f3f2f4a247f243003d28f3f4f8a249473d10d7403c00f3f6190fd7403c00f7f61a0ff3f8f9a2d7403c00f7f8190f6f1e0d11f3f2f8a24921ea20d86a4920ea30d86a6e1ed7403c00f78e190fd7403c00f78e1a0f',
        '9a1e2860d7403c00f3f2190f47f26400fd06e7f46400d7403c00f7f4190f',
    )]
    results = {}
    for sw in ('I428RF09', 'I429RF02'):
        data = (ROOT / 'images/stock_public_c166' / (sw + '.bin')).read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        locations = []
        for n, signature in enumerate(fixed):
            pattern = b''.join(b'.' if (n == 1 and k in (6, 7, 14, 15)) or (n == 10 and k in (58, 59, 64, 65)) else re.escape(bytes([v]))
                               for k, v in enumerate(signature))
            hits = [m.start() for m in re.finditer(pattern, data, re.S) if m.start() % 2 == 0]
            if len(hits) != 1:
                raise ValueError(f'{sw}: signature {n} not unique')
            locations.append(hits[0])
        tail = locations[1]
        for operand, relative in ((6, 46), (14, 36)):
            if int.from_bytes(data[tail + operand:tail + operand + 2], 'little') != ((tail + relative) & 0xffff):
                raise ValueError('unexpected absolute branch destination')
        command = [str(args.headless.resolve()), str(args.project.resolve()), args.project_name,
                   '-process', sw + '.bin', '-readOnly', '-noanalysis',
                   '-scriptPath', str(ROOT / 'tools/ghidra'),
                   '-postScript', 'VerifyImage.java', str(len(data)), sha,
                   '-postScript', 'ProbeMoveFlags.java',
                   '-postScript', 'ProbeAdaptation.java', *map(hex, locations),
                   '-postScript', 'ListAt.java', hex(locations[0]), '16',
                   hex(tail), '31', hex(locations[2]), '7', hex(locations[3]), '11',
                   hex(locations[4]), '14', hex(locations[5]), '14',
                   hex(locations[6]), '7', hex(locations[7]), '26', hex(locations[8]), '22', hex(locations[9]), '14',
                   hex(locations[10]), '26', hex(locations[11]), '8']
        proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
        output = proc.stdout + proc.stderr
        if proc.returncode or 'ERROR' in output or 'RESULT 3236/3236 adaptation cases passed' not in output or 'RESULT 42/42 move/PSW cases passed' not in output:
            raise RuntimeError(sw + ': failed probe\n' + '\n'.join(line for line in output.splitlines() if any(x in line for x in ('ERROR', 'Exception', 'mismatch', 'ProbeAdaptation.java>', 'ProbeMoveFlags.java>'))))
        records = [line.split('.java> ', 1)[1].split(' (GhidraScript)', 1)[0].rstrip()
                   for line in output.splitlines() if '.java> ' in line]
        for record in records:
            match = re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s', record)
            if match:
                address = int(match[1], 16)
                raw = bytes.fromhex(match[2])
                if data[address:address + len(raw)] != raw:
                    raise ValueError('listing differs from stock')
        results[sw] = {'sha256': sha, 'language': 'C166:LE:16:default',
                       'locations': dict(zip(('gate', 'controller_tail', 'selector', 'delta', 'timer_purge', 'timer_no_purge', 'upper_curve_gate', 'lower_curve_gate', 'permission', 'purge_override', 'purge_command', 'purge_clamp'), locations)),
                       'probe_cases': 3278, 'records': records}
        print(sw + ': 3278/3278 passed', flush=True)
    args.out.mkdir(parents=True, exist_ok=True)
    for sw, result in results.items():
        (args.out / (sw + '.json')).write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
