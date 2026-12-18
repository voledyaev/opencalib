"""Replay composed M74K DK1 permission with actual interpolation and recipe bytes."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'data/re/m74k_dk1_composed'
GH = '/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--followup-only', action='store_true')
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    db = json.loads((ROOT / 'data/markup.json').read_text())
    for sw in ('I428RF09', 'I429RF02'):
        image = (ROOT / 'images/stock_public_c166' / (sw + '.bin')).read_bytes()
        sha = hashlib.sha256(image).hexdigest()
        edits = db[sw]['functions']['dk1']['edits']
        for edit in edits:
            assert image[edit['addr']] == edit['stock']
        candidate = [e for e in edits if e['addr'] != 0x71971] + [{'addr': 0x71985, 'stock': image[0x71985], 'off': 0}]
        (OUT / (sw + '_research_candidate.json')).write_text(json.dumps({
            'status': 'research control only; not an approved user recipe',
            'stock_sha256': sha, 'edits': candidate,
            'hardware_verified': False, 'whole_DK1_effect_verified': False,
            'difference_from_original': 'preserve stock axis byte 71971=41; zero retained data byte 71985'}, indent=2) + '\n')
        patches = OUT / (sw + '_patches.txt')
        patches.write_text(''.join(f"{e['addr']:x} {e['stock']:02x} {e['off']:02x}\n" for e in edits))
        prior = json.loads((ROOT / f'data/re/m74k_dk1_followup/{sw}.json').read_text())
        assert prior['sha256'] == sha
        vectors = OUT / (sw + '_prior_curve.txt')
        vectors.write_text(''.join(f'{x} {y}\n' for x, y in enumerate(prior['curve_outputs']['original_recipe'])))
        writer = json.loads((ROOT / f'data/re/m74k_storage/{sw}.json').read_text())['locations']['load_writer']
        direct_stores = [m.start() for m in re.finditer(rb'\xf6.\x68\x00', image, re.S) if m.start() % 2 == 0]
        listing_args = []
        for address in direct_stores:
            listing_args += [hex(address - 4), '3']
        listing_args += [hex(writer - 0x40), '40', hex(0x24c72 if sw == 'I428RF09' else 0x24c2e), '34']
        third_entry = json.loads((ROOT / f'data/re/m74k_adaptation/{sw}.json').read_text())['locations']['gate'] - 20
        call = image[third_entry + 16:third_entry + 20]
        assert call[0] == 0xda
        third_helper = (call[1] << 16) | int.from_bytes(call[2:], 'little')
        command = [GH, str(ROOT / 'ghidra_work/M74K_followup'), 'audit', '-process', sw + '.bin',
                   '-readOnly', '-noanalysis', '-scriptPath', str(ROOT / 'tools/ghidra'),
                   '-postScript', 'VerifyImage.java', str(len(image)), sha,
                   '-postScript', 'ProbeMoveFlags.java',
                   '-postScript', 'ProbeM74kDk1Composed.java', hex(writer), str(patches), str(vectors), hex(third_entry), *(['followup'] if args.followup_only else []),
                   *(['-postScript', 'ListAt.java', *listing_args, hex(third_helper), '40'] if args.followup_only else [])]
        run = subprocess.run(command, capture_output=True, text=True, timeout=600)
        output = run.stdout + run.stderr
        (OUT / (sw + ('_followup_run.txt' if args.followup_only else '_run.txt'))).write_text('\n'.join(line.rstrip() for line in output.splitlines() if '.java> ' in line or 'Exception' in line or 'ERROR' in line) + '\n')
        expected = 'FOLLOWUP sources=8 learning=8 mutations=3 PASS' if args.followup_only else 'RESULT cases=28672'
        if run.returncode or 'ERROR' in output or expected not in output or '42/42 move/PSW' not in output:
            raise RuntimeError(output[-8000:])
        records = [line.split('.java> ', 1)[1].split(' (GhidraScript)', 1)[0].rstrip() for line in output.splitlines() if '.java> ' in line]
        listing = []
        for record in records:
            match = re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s', record)
            if match:
                address = int(match[1], 16)
                code = bytes.fromhex(match[2])
                assert image[address:address + len(code)] == code
                listing.append(record)
        result = {'direct_0068_store_candidates': [hex(a) for a in direct_stores],
                  'listing_bytes_checked': len(listing), 'sha256': sha, 'cases': 19 if args.followup_only else 28672, 'records': records, 'hardware_executed': False,
                  'interrupts_modelled': False, 'calls_rets': 'explicit validated PC bridges; hardware stack not executed',
                  'source_writer': hex(writer), 'entry': '0x444c4', 'stop_before': '0x4483a'}
        (OUT / (sw + ('_followup.json' if args.followup_only else '.json'))).write_text(json.dumps(result, indent=2) + '\n')
        print(sw + (': 19 followup cases passed' if args.followup_only else ': 28672 cases passed'), flush=True)


if __name__ == '__main__':
    main()
