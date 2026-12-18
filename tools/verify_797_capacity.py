"""Execute B120EQ16 capacity selection and removal/compaction; no full ECU/device model.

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
    p.add_argument('--out', type=Path, default=ROOT/'data/re/797_capacity')
    args = p.parse_args()
    reports = {}
    for sw, (size, sha, crc, base, listings) in IMAGES.items():
        if sw != "B120EQ16":
            continue
        listings = [(0x4565e,77),(0x4571a,70),(0x447f8,62),(0x4456e,224)]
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
        native_cases = 3347
        total_cases = native_cases+1210
        with tempfile.TemporaryDirectory(prefix='opencalib-797-') as project:
            command = [str(args.headless.resolve()), project, 'audit', '-import', str(path),
                       '-readOnly', '-loader', 'BinaryLoader', '-loader-baseAddr', hex(base),
                       '-processor', 'C166:LE:16:default', '-noanalysis',
                       '-scriptPath', str(ROOT/'tools/ghidra'),
                       '-postScript', 'ProbeMoveFlags.java',
                       '-postScript', 'ProbeBitFieldLow.java',
                       '-postScript', 'Probe797Capacity.java',
                       '-postScript', 'ListAt.java']
            for address, count in listings:
                command += [hex(address), str(count)]
            result = subprocess.run(command,capture_output=True,text=True,timeout=120)
        output = result.stdout+result.stderr
        if result.returncode or 'ERROR' in output or 'STOP' in output or f'RESULT {native_cases}/{native_cases} 797-capacity cases passed' not in output or 'RESULT 42/42 move/PSW cases passed' not in output or 'RESULT 1168/1168 BFLDL cases passed' not in output:
            raise RuntimeError(sw+': consumer verification failed\n'+'\n'.join(line for line in output.splitlines() if any(word in line for word in ('ERROR', 'Exception', 'mismatch', 'ROUTES', 'DPP_MODE', 'RESULT', 'Probe797Capacity.java:'))) [-4000:])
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
                       'mapping_status':'executed startup DPP; isolated direct r0 stack; runtime DPP context unverified',
                       'functions':functions, 'checksum_supported':checksum_supported,
                       'selection_entry':0x4565e,'selection_stop':0x45718,
                       'removal_entry':0x4571a,'removal_stop':0x457dc,
                       'calls_executed':'actual compaction and field copy bodies, explicit PC bridges',
                       'hardware_call_stack_executed':False,'final_rets_executed':False,
                       'case_counts':{'selector':3200,'removal':147,'cpu':42,'bfldl':1168},
                       'selector_class_variants':list(range(40)),'selector_initial_count':19,
                       'candidate_slots':list(range(19))+[None], 'ties_tested':True,
                       'removal_counts':[0,1,19,20],'removal_arguments':'every valid direct slot; 20 no-op; FF reverse scan/fallback controls',
                       'class_rules':[list(data[0xb55d4+14*i:0xb55e2+14*i]) for i in range(40)],
                       'startup_dpp_mapping_executed':True,'runtime_dpp_context_verified':False,
                       'physical_ram_compared':[0xf0000,0xf7fff],
                       'transport_executed':False,'full_dtc_behavior_verified':False,
                       'emulation_executed':True, 'cases':total_cases,
                       'dpp_mapping_verified':False, 'operands_injected':True, 'full_recipes_executed':False, 'hardware_executed':False,
                       'decoded_instructions':decoded, 'observations':observations}
        print(f'{sw}: {total_cases}/{total_cases} passed; checksum_supported=' + str(checksum_supported),flush=True)
    args.out.mkdir(parents=True,exist_ok=True)
    for sw, report in reports.items():
        (args.out/f'{sw}.json').write_text(json.dumps(report,indent=2)+'\n')


if __name__ == '__main__':
    main()
