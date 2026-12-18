"""Execute B120EQ16 cached-state bit12 reconciliation and state-array reset; no full ECU/device model.

Logical DPP operands injected, no claim of verified physical RAM mapping.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import zlib

from opencalib import checksum, markup

ROOT = Path(__file__).resolve().parents[1]
from verify_797_initial import IMAGES


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--headless', type=Path, required=True)
    p.add_argument('--out', type=Path, default=ROOT/'data/re/797_reconcile')
    args = p.parse_args()
    reports = {}
    for sw, (size, sha, crc, base, listings) in IMAGES.items():
        if sw != "B120EQ16":
            continue
        listings = [(0xa958e,15),(0xa95ae,23),(0xa9602,12),(0xa962a,20),(0xa9a3c,12)]
        path = ROOT/'images/stock_public_797'/f'{sw}.bin'
        data = path.read_bytes()
        if len(data) != size or hashlib.sha256(data).hexdigest() != sha or zlib.crc32(data) != crc:
            raise ValueError('image differs: '+sw)
        if [int.from_bytes(data[0xbc600+2*i:0xbc602+2*i], 'little') for i in range(3)] != [0xa91d,0x8323,0x8334]:
            raise ValueError('class source pointer table changed')
        entry = markup.get(sw)
        functions = {}
        if entry:
            for key, function in entry['functions'].items():
                edits = function.get('edits', [])
                bad = [e for e in edits if not 0 <= e['addr'] < len(data) or data[e['addr']] != e['stock']]
                if bad:
                    raise ValueError('stock markup mismatch: '+sw+'/'+key)
                functions[key] = {'stock_bytes_matched':len(edits), 'target_effect_verified':False}
        try:
            cs_params = checksum.find_params(data)
        except checksum.UnsupportedECU:
            checksum_supported = False
        else:
            if sw != 'B120EQ16' or not isinstance(cs_params, checksum.BlockParams):
                raise AssertionError('unreviewed checksum profile in audit')
            if not checksum.verify(data, cs_params):
                raise AssertionError('stock block checksum mismatch')
            checksum_supported = True
        targets = {key:[{'index':e['addr']-0xb99fe,'stock':e['stock'],'target':e['off']}
                       for e in function.get('edits',[]) if 0xb99fe <= e['addr'] < 0xb9a3d]
                   for key,function in entry['functions'].items()}
        if any(e['stock'] not in (2,3) or e['target'] != 0 for edits in targets.values() for e in edits):
            raise ValueError('class edit changed: review probe model')
        indices = sorted({1,61}|{e['index'] for edits in targets.values() for e in edits})
        native_cases = len(indices)*576+3
        total_cases = native_cases+1210
        with tempfile.TemporaryDirectory(prefix='opencalib-797-') as project:
            command = [str(args.headless.resolve()), project, 'audit', '-import', str(path),
                       '-readOnly', '-loader', 'BinaryLoader', '-loader-baseAddr', hex(base),
                       '-processor', 'C166:LE:16:default', '-noanalysis',
                       '-scriptPath', str(ROOT/'tools/ghidra'),
                       '-postScript', 'ProbeMoveFlags.java',
                       '-postScript', 'ProbeBitFieldLow.java',
                       '-postScript', 'Probe797Reconcile.java', ','.join(map(str,indices)),
                       '-postScript', 'ListAt.java']
            for address, count in listings:
                command += [hex(address), str(count)]
            result = subprocess.run(command,capture_output=True,text=True,timeout=120)
        output = result.stdout+result.stderr
        if result.returncode or 'ERROR' in output or 'STOP' in output or f'RESULT {native_cases}/{native_cases} 797-reconcile cases passed' not in output or 'RESULT 1168/1168 BFLDL cases passed' not in output or 'RESULT 42/42 move/PSW cases passed' not in output:
            raise RuntimeError(sw+': consumer verification failed\n'+'\n'.join(line for line in output.splitlines() if any(word in line for word in ('ERROR', 'Exception', 'mismatch', 'ROUTES', 'DPP_MODE', 'RESULT', 'Probe797Reconcile.java:'))) [-4000:])
        observations = [line.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip()
                        for line in output.splitlines() if '.java> ' in line]
        decoded = 0
        for line in observations:
            match = re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s',line)
            if match:
                at = int(match[1],16)-base;raw = bytes.fromhex(match[2])
                if at < 0 or data[at:at+len(raw)] != raw:
                    raise AssertionError('listing differs')
                decoded += 1
        if decoded != sum(count for address,count in listings):
            raise AssertionError('incomplete listing')
        reports[sw] = {'software':sw, 'sha256':sha, 'size':size,
                       'crc32_matches_archive_bin_entry':f'{crc:08x}',
                       'identifier_offset':data.find(sw.encode('ascii')),
                       'processor_configuration':'C166:LE:16:default',
                       'exact_mcu_verified':False, 'mapping_base':base,
                       'mapping_status':'startup DPP stores executed; table/cache pointers mapped; direct isolated stack',
                       'functions':functions, 'checksum_supported':checksum_supported,
                       'reconcile_entry':0xa958e,'reconcile_stop':0xa966e,
                       'reset_entry':0xa9a3c,'reset_stop':0xa9a58,
                       'clear_routine_pointer_candidate':{'file_offset':0xba59a,'encoded_target':0xa99f2,'use_verified':False},
                       'startup_dpp_mapping_executed':True,'runtime_dpp_context_verified':False,
                       'calls_executed':False,'final_rets_executed':False,
                       'state_base_under_startup_dpp':0xf3004,'cache_base_under_startup_dpp':0xf2d0c,
                       'stack_mapping':'isolated direct r0 locals',
                       'recipe_class_edits':targets, 'tested_indices':indices,
                       'case_counts':{'reconcile':native_cases-3,'reset':3,'cpu':42,'bfldl':1168},
                       'emulation_executed':True, 'cases':total_cases,
                       'dpp_mapping_verified':False, 'operands_injected':True, 'full_recipes_executed':False, 'hardware_executed':False,
                       'decoded_instructions':decoded, 'observations':observations}
        print(f'{sw}: {total_cases}/{total_cases} passed; checksum_supported=' + str(checksum_supported),flush=True)
    args.out.mkdir(parents=True,exist_ok=True)
    for sw, report in reports.items():
        (args.out/f'{sw}.json').write_text(json.dumps(report,indent=2)+'\n')


if __name__ == '__main__':
    main()
