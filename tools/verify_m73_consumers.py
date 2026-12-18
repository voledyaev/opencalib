"""Execute two M73 DK1 curve consumers on stock and existing recipe values.

Only interpolation and direct threshold consumers; no hardware/control loop.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from audit_st10_sets import audit
from opencalib import markup

ROOT = Path(__file__).resolve().parents[1]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--headless', type=Path, required=True)
    p.add_argument('--out', type=Path, default=ROOT/'data/re/m73_consumers')
    args = p.parse_args()
    reports = {}
    for sw in [f'{v}303{s}' for v in 'IA' for s in ('CD04', 'CE05', 'CF06')]:
        path = ROOT/'images/stock_public_c166'/f'{sw}.bin'
        data = path.read_bytes()
        report = audit(data, markup.get(sw))
        if any(s['stock_mismatches'] for s in report['sets'].values()):
            raise ValueError('stock markup mismatch')
        curves = {c['values']: c for c in report['sets']['dk1']['edited_curves']}
        first, second = curves[0x65978], curves[0x65964]
        if (first['before'] != [2700]*8 or second['before'] != [1200,900,550,250,50]
                or first['after'] != [0,0,0,0,0,0,2560,0] or second['after'] != [176,900,550,250,50]):
            raise ValueError('recipe changed')
        if first['helper'] != second['helper']:
            raise ValueError('different helpers')
        consumers = [c['callsite']+20 for c in (first,second)]
        timer_bit = data[consumers[1]+6] >> 4
        if timer_bit not in (9, 11):
            raise ValueError('unexpected timer bit')
        counter = int.from_bytes(data[consumers[1]+2:consumers[1]+4], 'little')
        timer_flags = 0xfd00 + 2*data[consumers[1]+7]
        if (counter, timer_flags) not in ((0xa3a8, 0xfdba), (0xa3b2, 0xfdbc)):
            raise ValueError('unsupported timer layout')
        counter_raw = counter.to_bytes(2, 'little').hex()
        flags_raw = f'{(timer_flags-0xfd00)//2:02x}'
        timer_set, timer_clear = f'{timer_bit:x}f', f'{timer_bit:x}e'
        for at, sig in zip(consumers, ('d7403d0042f468009d026f880d016e884a88f86e4af806e5',
                                      f'42f4{counter_raw}ed02{timer_set}{flags_raw}0d07248f{counter_raw}{timer_clear}{flags_raw}0d03{timer_clear}{flags_raw}f68e{counter_raw}')):
            raw = bytes.fromhex(sig)
            if data[at:at+len(raw)] != raw:
                raise ValueError('consumer signature changed')
        sha = hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory(prefix='opencalib-m73-') as project:
            cmd = [str(args.headless.resolve()), project, 'audit', '-import', str(path),
                   '-readOnly', '-loader', 'BinaryLoader', '-loader-baseAddr', '0x0',
                   '-processor', 'C166:LE:16:default', '-noanalysis', '-scriptPath', str(ROOT/'tools/ghidra'),
                   '-postScript', 'VerifyImage.java', str(len(data)), sha,
                   '-postScript', 'ProbeMoveFlags.java',
                   '-postScript', 'ProbeM73CurveConsumers.java',
                   *map(hex, (first['descriptor'],second['descriptor'],first['helper'],*consumers)), str(timer_bit), hex(counter), hex(timer_flags),
                   '-postScript', 'ListAt.java', hex(first['callsite']), '12', hex(second['callsite']), '16']
            result = subprocess.run(cmd,capture_output=True,text=True,timeout=300)
        output = result.stdout+result.stderr
        if result.returncode or 'ERROR' in output or 'RESULT 7168/7168 M73-curve-consumer cases passed' not in output or 'RESULT 42/42 move/PSW cases passed' not in output:
            raise RuntimeError(sw+': probe failed\n'+output[-4500:])
        observations = [line.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip()
                        for line in output.splitlines() if '.java> ' in line]
        for line in observations:
            m = re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s',line)
            if m:
                at = int(m[1],16);raw = bytes.fromhex(m[2])
                if data[at:at+len(raw)] != raw:
                    raise ValueError('listing differs')
        reports[sw] = {'software':sw,'sha256':sha,'cases':7210,
                       'descriptors':[first['descriptor'],second['descriptor']],
                       'helper':first['helper'],'consumers':consumers,'timer_bit':timer_bit,'counter':counter,'timer_flags':timer_flags,
                       'complete_recipe_executed':False,'hardware_executed':False,
                       'input_reachability_verified':False,'observations':observations}
        print(sw+': 7210/7210 passed',flush=True)
    args.out.mkdir(parents=True,exist_ok=True)
    for sw, report in reports.items():
        (args.out/f'{sw}.json').write_text(json.dumps(report,indent=2)+'\n')


if __name__ == '__main__':
    main()
