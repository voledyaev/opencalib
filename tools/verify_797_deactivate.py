"""Execute B120EQ16 deactivation, retained records and deletion with composed response selection; no full ECU/device model.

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
    p.add_argument('--out', type=Path, default=ROOT/'data/re/797_deactivate')
    args = p.parse_args()
    reports = {}
    for sw, (size, sha, crc, base, listings) in IMAGES.items():
        if sw != "B120EQ16":
            continue
        listings = [(0x44d34,125),(0x44e8c,52),(0x44f16,11),(0x4489c,5)]
        path = ROOT/'images/stock_public_797'/f'{sw}.bin'
        data = path.read_bytes()
        if len(data) != size or hashlib.sha256(data).hexdigest() != sha or zlib.crc32(data) != crc:
            raise ValueError('image differs: '+sw)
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
        indices = sorted({1,61}|{e['addr']-0xb99fe for f in entry['functions'].values() for e in f.get('edits',[]) if 0xb99fe <= e['addr'] < 0xb9a3d})
        native_cases = len(indices)*456
        total_cases = native_cases+1210
        with tempfile.TemporaryDirectory(prefix='opencalib-797-') as project:
            command = [str(args.headless.resolve()), project, 'audit', '-import', str(path),
                       '-readOnly', '-loader', 'BinaryLoader', '-loader-baseAddr', hex(base),
                       '-processor', 'C166:LE:16:default', '-noanalysis',
                       '-scriptPath', str(ROOT/'tools/ghidra'),
                       '-postScript', 'ProbeMoveFlags.java',
                       '-postScript', 'ProbeBitFieldLow.java',
                       '-postScript', 'Probe797Deactivate.java', ','.join(map(str,indices)),
                       '-postScript', 'ListAt.java']
            for address, count in listings:
                command += [hex(address), str(count)]
            result = subprocess.run(command,capture_output=True,text=True,timeout=300)
        output = result.stdout+result.stderr
        if result.returncode or 'ERROR' in output or 'STOP' in output or f'RESULT {native_cases}/{native_cases} 797-deactivate cases passed' not in output or 'RESULT 42/42 move/PSW cases passed' not in output or 'RESULT 1168/1168 BFLDL cases passed' not in output:
            raise RuntimeError(sw+': consumer verification failed\n'+'\n'.join(line for line in output.splitlines() if any(word in line for word in ('ERROR', 'Exception', 'mismatch', 'ROUTES', 'DPP_MODE', 'RESULT', 'Probe797Deactivate.java:'))) [-4000:])
        observations = [line.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip()
                        for line in output.splitlines() if '.java> ' in line]
        outcomes = re.search(r'OUTCOMES deleted=(\d+) selected3=(\d+) selected7=(\d+)',output)
        if not outcomes:
            raise AssertionError('missing outcomes')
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
                       'mapping_status':'executed startup DPP; isolated direct r0 stack; runtime DPP context unverified',
                       'functions':functions, 'checksum_supported':checksum_supported,
                       'deactivation_entry':0x44d34,'deactivation_stop':0x44f2e,
                       'calls_executed':'actual notification/constant leaf/removal/compaction/cache/copy/exclusion bodies, explicit PC bridges',
                       'hardware_call_stack_executed':False,'final_rets_executed':False,
                       'case_counts':{'recipe_class_matrix':len(indices)*384,'class9_deletion_controls':len(indices)*48,'late_slot_gate_source_controls':len(indices)*24,'selection_and_serializer_runs_each_inside_scenarios':2*native_cases,'cpu':42,'bfldl':1168},
                       'tested_indices':indices,'initial_cache_counts':[1,20], 'matching_slots':[0,19],
                       'class_variants':[0,2,3,9],'class9_is_research_control':True,
                       'source_values':[0,1,2], 'source2_only_in_late_slot_controls':True,
                       'argument_variants':[0,0x702], 'old_state_bit0':[0,1], 'counter7_variants':[0,1,2],
                       'counter6_initial':'0 if old confirmed bit clear, else255',
                       'initial_status_base':0xa519,'initial_confirmed_and_report_bits':'all four combinations',
                       'calibration_b9afa_variants':[0,1],'gate_variants':[0,1],
                       'startup_dpp_mapping_executed':True,'runtime_dpp_context_verified':False,
                       'physical_ram_compared':[0xf0000,0xf7fff],
                       'transport_executed':False,'full_dtc_behavior_verified':False,
                       'emulation_executed':True, 'cases':total_cases,
                       'observed_outcomes':dict(zip(['deleted','selected3','selected7'],map(int,outcomes.groups()))),
                       'dpp_mapping_verified':False, 'operands_injected':True, 'full_recipes_executed':False, 'hardware_executed':False,
                       'decoded_instructions':decoded, 'observations':observations}
        print(f'{sw}: {total_cases}/{total_cases} passed; checksum_supported=' + str(checksum_supported),flush=True)
    args.out.mkdir(parents=True,exist_ok=True)
    for sw, report in reports.items():
        (args.out/f'{sw}.json').write_text(json.dumps(report,indent=2)+'\n')


if __name__ == '__main__':
    main()
