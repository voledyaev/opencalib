"""Native ST10 DK2 consumer probes and bounded listing inventory."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'data/re/st10_dk2_effect'
GH = '/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless'
SOFTWARE = ['I428RF09', 'I429RF02'] + [f'{p}303{s}' for p in 'IA' for s in ('CD04','CE05','CF06')]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory-only', action='store_true')
    parser.add_argument('--software', nargs='+', default=SOFTWARE)
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    for sw in args.software:
        path = ROOT / 'images/stock_public_c166' / (sw + '.bin')
        image = path.read_bytes(); sha = hashlib.sha256(image).hexdigest()
        family = 'm74k_sets' if sw[1:4] in ('428','429') else 'm73_sets'
        old = json.loads((ROOT / f'data/re/{family}/{sw}.json').read_text())
        assert old['sha256'] == sha
        assert old['monitor_count'] == 62
        candidates = old['sets']['dk2']['read_candidates']
        entries = sorted({a for item in candidates for a in item['extp_candidates']})
        listings = []
        for at in entries:
            listings.extend([hex(at), '22'])
        probe_args = []
        locations = []
        if not args.inventory_only:
            db = json.loads((ROOT / 'data/markup.json').read_text())[sw]
            edits = db['functions']['dk2']['edits']
            for edit in edits:
                assert image[edit['addr']] == edit['stock']
            cal = next(e['addr'] for e in edits if e['addr'] & 0xfff == 0x2b9) - 0x2b9
            operands = {item['address']: item['extp_candidates'] for item in candidates}
            for at in operands[cal + 0x236]:
                assert image[at+4:at+6] == bytes.fromhex('42fc')
                assert image[at-8:at] == bytes.fromhex('d7403d00f2fcb400')
                listings += [hex(at-8), '12']
                output = image[at+27] & 15
                assert output in (14,15)
                locations.append(f'threshold {hex(at)} {output}')
            for at in operands[cal + 0x23e]:
                reg = image[at+5] & 15
                assert reg in (9,12)
                assert image[at-8:at] == bytes.fromhex('d7403d00f2') + bytes([0xf0|reg]) + bytes.fromhex('6200')
                listings += [hex(at-8), '12']
                locations.append(f'window {hex(at)} {reg}')
            [option] = operands[cal + 0x2b9]
            counter = int.from_bytes(image[option+46:option+48], 'little')
            flag_op = image[option+58:option+60]
            flag_bit = flag_op[0] >> 4
            flag_address = 0xfd00 + 2 * flag_op[1]
            locations.append(f'option {hex(option)} {hex(counter)} {hex(flag_address)} {flag_bit}')
            for at in operands[cal + 0x310]:
                assert image[at+8:at+11] == bytes.fromhex('4af1f8')
                bit = image[at+11] & 15
                locations.append(f'switch {hex(at)} {bit}')
            signal_prefix = bytes.fromhex('d740') + bytes([cal>>14,0]) + bytes.fromhex('f3fe') + ((cal+0x22c)&0x3fff).to_bytes(2,'little') + bytes.fromhex('4af7fc0f7d05')
            signal_hits = [m.start() for m in re.finditer(re.escape(signal_prefix), image) if m.start()%2==0]
            assert len(signal_hits) == 1
            locations.append(f'signal {hex(signal_hits[0])}')
            manifest = OUT / (sw + '_patches.txt')
            manifest.write_text(''.join(f"{e['addr']:x} {e['stock']:02x} {e['off']:02x}\n" for e in edits))
            config = OUT / (sw + '_locations.txt')
            config.write_text('\n'.join(locations) + '\n')
            probe_args = ['-postScript','ProbeMoveFlags.java','-postScript','ProbeBitMove.java',
                          '-postScript','ProbeSt10Dk2Effect.java',hex(cal),hex(old['monitor_mask']),str(manifest),str(config)]
        # Existing fresh project for both M74K; fresh imports isolate all M73.
        import tempfile
        with tempfile.TemporaryDirectory(prefix='opencalib-dk2-') as temporary:
            command = [GH, temporary, 'audit', '-import', str(path), '-readOnly',
                       '-loader', 'BinaryLoader', '-loader-baseAddr', '0x0',
                       '-processor', 'C166:LE:16:default', '-noanalysis',
                       '-scriptPath', str(ROOT / 'tools/ghidra'),
                       '-postScript', 'VerifyImage.java', str(len(image)), sha,
                       *probe_args, '-postScript', 'ListAt.java', *listings]
            run = subprocess.run(command, capture_output=True, text=True, timeout=300)
        output = run.stdout + run.stderr
        if run.returncode or 'ERROR' in output or 'STOP:' in output:
            raise RuntimeError(output[-5000:])
        records = [line.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip() for line in output.splitlines() if '.java> ' in line]
        for record in records:
            match = re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s', record)
            if match:
                address=int(match[1],16); code=bytes.fromhex(match[2]); assert image[address:address+len(code)]==code
        if not args.inventory_only and ('RESULT cases=' not in output or '42/42 move/PSW' not in output or '8/8 passed' not in output):
            raise RuntimeError(output[-5000:])
        if not args.inventory_only:
            total = next(record for record in records if record.startswith('RESULT cases='))
            match = re.fullmatch(r'RESULT cases=(\d+) groups=\[(.*)\] PASS', total)
            counts = [int(value.strip()) for value in match[2].split(',')]
            (OUT / (sw + '.json')).write_text(json.dumps({'sha256':sha,'locations':locations,
                'native_cases':int(match[1]),'group_case_counts':dict(zip(['threshold','window','option','switch','signal'],counts)),
                'guarded_scope':'all XRAM F0000..F7FFF, local RAM A000..A3FF, flag words FD00..FDFF',
                'whole_DK2_effect_verified':False,'input_reachability_verified':False,
                'scope':'native bounded consumers; not complete DK2 function/hardware',
                'observations':records,'variants':['stock','full_recipe','monitor_masks_only','non_monitor_edits_only'],
                'hardware_executed':False,'interrupts_modelled':False},indent=2)+'\n')
        (OUT / (sw + '_inventory.txt')).write_text('\n'.join(records)+'\n')
        print(sw + (': inventory passed' if args.inventory_only else ': native consumer probes passed'), flush=True)


if __name__ == '__main__':
    main()
