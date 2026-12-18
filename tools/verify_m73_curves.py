"""Replay the actual first DK1 curve edits on six I303/A303 stock images.

Imports are read-only and discarded; no saved Ghidra programs are required.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_st10_sets import audit

ROOT = Path(__file__).resolve().parents[1]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--headless', type=Path, required=True)
    p.add_argument('--project', type=Path, default=ROOT / 'ghidra_work/M74K_followup')
    p.add_argument('--project-name', default='audit')
    p.add_argument('--out', type=Path, default=ROOT / 'data/re/m73_sets')
    args = p.parse_args()
    db = json.loads((ROOT / 'data/markup.json').read_text())
    results = {}
    for sw, entry in db.items():
        if entry.get('type') != 'М73':
            continue
        path = ROOT / 'images/stock_public_c166' / (sw + '.bin')
        data = path.read_bytes()
        report = audit(data, entry)
        curves = report['sets']['dk1']['edited_curves']
        curve = next(c for c in curves if c['values'] == 0x65978)
        edited = {e['addr'] for e in entry['functions']['dk1']['edits']}
        if (curve['before'] != [2700] * 8 or curve['after'] != [0, 0, 0, 0, 0, 0, 2560, 0]
                or edited.intersection(range(curve['axis'], curve['axis'] + 8))):
            raise ValueError('recipe/axis changed: review probe reconstruction')
        command = [str(args.headless.resolve()), str(args.project.resolve()), args.project_name,
                   '-import', str(path), '-readOnly', '-loader', 'BinaryLoader',
                   '-loader-baseAddr', '0x0', '-processor', 'C166:LE:16:default', '-noanalysis',
                   '-scriptPath', str(ROOT / 'tools/ghidra'),
                   '-postScript', 'VerifyImage.java', str(len(data)), hashlib.sha256(data).hexdigest(),
                   '-postScript', 'ProbeMoveFlags.java',
                   '-postScript', 'ProbeCurve.java', hex(curve['descriptor']), hex(curve['helper']), 'keep_axis',
                   '-postScript', 'ListAt.java', hex(curve['callsite']), '12']
        proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
        output = proc.stdout + proc.stderr
        if (proc.returncode or 'ERROR' in output or 'RESULT 768/768 curve cases passed' not in output
                or 'RESULT 42/42 move/PSW cases passed' not in output):
            raise RuntimeError(sw + ': failed probe\n' + output[-5000:])
        vectors = {name: [None] * 256 for name in ('stock', 'original_recipe', 'full_curve_zeroed')}
        for name, x, y in re.findall(r'variant=(\w+) input=(\d+) result=(\d+)', output):
            if vectors[name][int(x)] is not None:
                raise ValueError('duplicate observation')
            vectors[name][int(x)] = int(y)
        if any(None in v for v in vectors.values()):
            raise ValueError('missing curve observations')
        records = [line.split('.java> ', 1)[1].split(' (GhidraScript)', 1)[0].rstrip()
                   for line in output.splitlines() if '.java> ' in line and 'CURVE descriptor=' not in line]
        report['curve_probe'] = {'cases': 810, 'descriptor': curve['descriptor'], 'helper': curve['helper'],
                                 'outputs': vectors, 'records': records}
        results[sw] = {'software': sw, **report}
        print(sw + ': 810/810 passed', flush=True)
    args.out.mkdir(parents=True, exist_ok=True)
    for sw, result in results.items():
        (args.out / (sw + '.json')).write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
