"""Execute B120EQ16 factory descriptor processing, native copy and state-array initialization; no full ECU/device model.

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
    p.add_argument('--out', type=Path, default=ROOT/'data/re/797_config')
    args = p.parse_args()
    reports = {}
    for sw, (size, sha, crc, base, listings) in IMAGES.items():
        if sw != "B120EQ16":
            continue
        listings = [(0x180e8,6),(0x18378,140),(0x184ee,13),(0x18c92,21),(0x18192,51)]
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
        native_cases = 64
        total_cases = native_cases+42
        with tempfile.TemporaryDirectory(prefix='opencalib-797-') as project:
            command = [str(args.headless.resolve()), project, 'audit', '-import', str(path),
                       '-readOnly', '-loader', 'BinaryLoader', '-loader-baseAddr', hex(base),
                       '-processor', 'C166:LE:16:default', '-noanalysis',
                       '-scriptPath', str(ROOT/'tools/ghidra'),
                       '-postScript', 'ProbeMoveFlags.java',
                       '-postScript', 'Probe797Config.java',
                       '-postScript', 'ListAt.java']
            for address, count in listings:
                command += [hex(address), str(count)]
            result = subprocess.run(command,capture_output=True,text=True,timeout=300)
        output = result.stdout+result.stderr
        if result.returncode or 'ERROR' in output or 'STOP' in output or f'RESULT {native_cases}/{native_cases} 797-config cases passed' not in output or 'RESULT 42/42 move/PSW cases passed' not in output:
            raise RuntimeError(sw+': consumer verification failed\n'+'\n'.join(line for line in output.splitlines() if any(word in line for word in ('ERROR', 'Exception', 'mismatch', 'ROUTES', 'DPP_MODE', 'RESULT', 'Probe797Config.java:'))) [-4000:])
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
                       'mapping_status':'actual SFR DPP reads including temporary DPP0 changes; isolated direct r0 stack; external runtime context unverified',
                       'functions':functions, 'checksum_supported':checksum_supported,
                       'argument_setup_entry':0x180e8,'argument_setup_stop':0x180fc,
                       'factory_config_entry':0x18378,'factory_config_stop':0x18510,
                       'state_init_entry':0x18192,'state_init_stop':0x1821e,
                       'root_descriptor_file':0x1c400,'factory_records_file':0x1db70,
                       'factory_record_types':[1,2,8],'other_record_types_executed':False,
                       'copied_bytes':54,'copy_source_file':0x1db86,'copy_destination_logical':0xe122,
                       'type1_payload_pointer':{'offset':0x1b74,'page':7},
                       'state_array_base':0xe1b8,'state_array_count':11,'state_record_size':8,
                       'initial_service_pointer':0xe162,'initial_encoded_target':0x1868a,
                       'initial_cursor_reader_entry':0x1870e,'initial_cursor_reader_stop':0x18726,
                       'initial_target_loaded':0x1868a,'initial_reader_upstream_conditions_and_target_body_executed':False,
                       'case_counts':{'composed_factory_setup':64,'cpu':42},
                       'initial_dpp0_values':[0,0x2e,0x3d,0x3ff],'initial_dpp2_values':[0,0x3c,0x3d,0x3ff],
                       'restored_or_configured_dpp':[0x2e,0x2f,0x3c,3],
                       'calls_executed':'actual far copy body via explicit PC CALLS/RETS bridge',
                       'top_level_calls_and_final_rets_executed':False,'hardware_stack_executed':False,
                       'sfr_ff6a_model':'injected storage value; checks bit7 clear only, not device behavior',
                       'registration_or_task_selection_executed':False,'full_boot_executed':False,
                       'startup_dpp_mapping_executed':True,'runtime_dpp_context_verified':False,
                       'physical_ram_compared':[0xe100,0xe2ff],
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
