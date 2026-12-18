"""Native group representatives and strict canonical checksum-profile manifest.

No download, source/DB/registry edits, image writes or new production enablement.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'data/re/797_groups'
REPRESENTATIVES=('B174DT07','B105DQ09','22YC041S','B122HR91')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def measure_baseline_references(rows):
    for sw in ('B120EQ16','B120ER19','B126ER02'):
        row=rows[sw];primary=row['primary'];data=(ROOT/'images/stock_public_797'/(sw+'.bin')).read_bytes()
        assert digest(data)==row['sha256']
        entry=int(primary['entry_file'],16)
        operands=[int(primary[key],16)for key in ('accumulator_logical','pointer_logical','count_logical')]
        with tempfile.TemporaryDirectory(prefix='797-reference-boundaries-')as project:
            scripts=Path(project)/'scripts';scripts.mkdir();(scripts/'Probe797Groups.java').write_bytes((ROOT/'tools/ghidra/Probe797Groups.java').read_bytes())
            command=['/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless',project,'reference','-import',str(ROOT/'images/stock_public_797'/(sw+'.bin')),
                     '-readOnly','-loader','BinaryLoader','-loader-baseAddr','0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(scripts),
                     '-postScript','Probe797Groups.java',hex(entry),*(hex(value)for value in operands),'selector-only']
            result=subprocess.run(command,capture_output=True,text=True,timeout=120)
        output=result.stdout+result.stderr
        if result.returncode or 'ERROR'in output or 'RESULT 16/16 native selectors passed; 3 routine boundaries measured'not in output:
            raise RuntimeError(sw+'\n'+'\n'.join(line for line in output.splitlines()if any(key in line for key in ('ERROR','Exception','RESULT','mismatch','boundary','Probe797Groups.java:')))[-5000:])
        observations=[line.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip()for line in output.splitlines()if '.java> 'in line]
        functions={};decoded=0
        for line in observations:
            if line.startswith('CODE '):
                _,role,address,raw,*text=line.split(' ');at=int(address,16);code=bytes.fromhex(raw);assert data[at:at+len(code)]==code;decoded+=1
            elif line.startswith('FUNCTION '):
                _,role,start,end,count,returns=line.split();a,z=int(start,16),int(end,16)
                functions[role]=dict(start=hex(a),end_exclusive=hex(z),instructions=int(count),terminal_returns=int(returns),sha256=digest(data[a:z]))
        assert set(functions)=={'caller','helper','selector'} and decoded==sum(function['instructions']for function in functions.values())
        report=dict(software=sw,sha256=row['sha256'],native_primary_cases_in_this_run=0,
                    prior_native_primary_evidence='data/re/797_checksum_native/'if sw=='B120EQ16'else'data/re/797_additional/'+sw+'.json',
                    native_selector_cases=16,measured_functions=functions,decoded_byte_checked=decoded,
                    caller_body_natively_executed=False,hardware_executed=False,observations=observations)
        (OUT/(sw+'_reference.json')).write_text(json.dumps(report,indent=2)+'\n')
        print(f'{sw}: reference whole-function bounds +16 native selectors; {decoded} byte-checked instructions',flush=True)


def initial_blockers(row):
    primary=row['primary'];reasons=[]
    if not primary or primary['kind']!='DPP0' or primary['record_count']!=48:
        reasons.append('supported 48-record primary DPP0 layout not established for this format')
    elif primary['stored_matches']!=48 or primary['missing']!=0:
        reasons.append('stored checksum records are not all consistent')
    if row['observed_software_slot'] is None:
        reasons.append('canonical primary software-ID slot not established for available format')
    elif row['observed_software_slot']!=row['software']:
        reasons.append('declared identifier differs from observed primary software ID')
    return reasons


def finalize_guardmanifest():
    path=OUT/'guardmanifest.json';document=json.loads(path.read_text())
    initial_five={'B120EQ16','B120ER16','B120ER19','B122HR01','B126ER02'}
    references={}
    coverage_rows={row['software']:row for row in json.loads((ROOT/'data/re/797_coverage/coverage.json').read_text())['images']}
    for profile in document['profiles']:
        representative=profile['native_representative']
        evidence_file=representative+('.json'if representative in REPRESENTATIVES else'_reference.json')
        evidence=json.loads((OUT/evidence_file).read_text());references[representative]=evidence
        assert evidence['native_selector_cases']==16
        byte_counts=Counter()
        for line in evidence['observations']:
            if line.startswith('CODE '):
                _,role,address,raw,*_=line.split(' ');byte_counts[role]+=len(bytes.fromhex(raw))
        for role,function in evidence['measured_functions'].items():
            assert byte_counts[role]==int(function['end_exclusive'],16)-int(function['start'],16)
            assert function['terminal_returns']==(3 if role=='selector'else 1)
        for anchor in profile['full_function_anchors']:
            measured=evidence['measured_functions'][anchor['role']]
            assert anchor['start']==measured['start'] and anchor['end_exclusive']==measured['end_exclusive'] and anchor['sha256']==measured['sha256']
        data=(ROOT/'images/stock_public_797'/(profile['software']+'.bin')).read_bytes()
        assert digest(data)==coverage_rows[profile['software']]['sha256']
        assert data[0xb8337:0xb833f]==profile['software'].encode()
        first=struct.unpack_from('<I',data,0x1e0)[0];assert first!=0
        profile['reference_function_evidence']=evidence_file
        profile['native_selector_cases_in_reference']=16
        profile['alternative_table_guard']=dict(address='0x1e0',width_bytes=4,required='u32 little-endian is nonzero',observed=hex(first))
        profile['full_function_anchors_match_measured_reference']=True
        profile['all_function_span_bytes_covered_by_CFG']=True
        profile['source_sha256']=digest(data)
    for excluded in document['excluded']:
        row=coverage_rows[excluded['software']];primary=row['primary']
        reasons=initial_blockers(row)
        if reasons:excluded['reasons']=reasons
        excluded['observed_primary_ID']=row['observed_software_slot']
        excluded['package_integrity_verified']=row['package']['package_integrity_verified']
        excluded['checksum_evidence']=dict(matches=primary['stored_matches'],records=primary['record_count'],missing=primary['missing'])if primary else None
    assert len(document['profiles'])==34 and len(document['excluded'])==12
    document['summary'].update(native_primary_cases=400,native_selector_cases=112,
        measured_reference_images=sorted(references),measured_full_functions=21,
        decoded_byte_checked=sum(evidence['decoded_byte_checked']for evidence in references.values()),
        initial_five_profile_count=sum(profile['software']in initial_five for profile in document['profiles']),
        additional_to_initial_five=sum(profile['software']not in initial_five for profile in document['profiles']))
    path.write_text(json.dumps(document,indent=2)+'\n')
    return document['summary']


def word_sum(data, start, end):
    return sum(value[0] for value in struct.iter_unpack('<H', data[start:end+1])) & 0xffffffff


def stock_records(data, reference_bounds):
    records=[]
    for index, (expected_start, expected_end) in enumerate(reference_bounds):
        start,end,stored,inverse=struct.unpack_from('<4I',data,0xb7800+16*index)
        assert (start,end)==(expected_start,expected_end)
        calculated=word_sum(data,start,end)
        records.append(dict(index=index,start=hex(start),end=hex(end),stored=hex(stored),
                            calculated=hex(calculated),inverse=hex(inverse),
                            sum_matches=stored==calculated,inverse_matches=inverse==(stored^0xffffffff)))
    return records


def repair_RAM_copy(data, bounds):
    staged=bytearray(data)
    for index in range(48):
        struct.pack_into('<II',staged,0xb7800+16*index+8,0,0xffffffff)
    values=[word_sum(staged,start,end)for start,end in bounds]
    for index,value in enumerate(values):
        struct.pack_into('<II',staged,0xb7800+16*index+8,value,value^0xffffffff)
    checked=stock_records(staged,bounds)
    assert all(record['sum_matches']and record['inverse_matches']for record in checked)
    changed=[offset for offset,(a,b)in enumerate(zip(data,staged))if a!=b]
    assert all(0xb7800<=offset<0xb7b00 and (offset-0xb7800)%16>=8 for offset in changed)
    return dict(normalized_pairs=48,repaired_matches=48,field_only_changes=True,
                changed_bytes=len(changed),changed_records=sorted({(offset-0xb7800)//16 for offset in changed}),
                repaired_checksum_values=[hex(value)for value in values],repaired_RAM_SHA256=digest(staged),
                output_BIN_written=False)


def parse_all_native(sw,row,data,observations):
    functions={};decoded=0;repair_values={};calls=[]
    for line in observations:
        if line.startswith('CODE '):
            _,role,address,raw,*_=line.split(' ');at=int(address,16);code=bytes.fromhex(raw)
            assert data[at:at+len(code)]==code;decoded+=1
        elif line.startswith('FUNCTION '):
            _,role,start,end,count,returns=line.split();a,z=int(start,16),int(end,16)
            functions[role]=dict(start=hex(a),end_exclusive=hex(z),instructions=int(count),terminal_returns=int(returns),sha256=digest(data[a:z]))
        elif line.startswith('FUNCTION_CALL '):
            _,role,address,target=line.split();calls.append(dict(role=role,address=hex(int(address,16)),target=hex(int(target,16))))
        elif line.startswith('REPAIR_VALUE '):
            _,index,stored,calculated=line.split();repair_values[int(index)]=dict(stored=hex(int(stored,16)),calculated=hex(int(calculated,16)))
    assert set(functions)=={'caller','helper','selector'} and decoded==sum(function['instructions']for function in functions.values())
    byte_counts=Counter()
    for line in observations:
        if line.startswith('CODE '):
            _,role,address,raw,*_=line.split(' ');byte_counts[role]+=len(bytes.fromhex(raw))
    for role,function in functions.items():
        assert byte_counts[role]==int(function['end_exclusive'],16)-int(function['start'],16)
    entry=int(row['primary']['entry_file'],16)
    assert any(call['role']=='caller'and int(call['target'],16)==entry for call in calls)
    assert any(call['role']=='caller'and int(call['target'],16)==entry+0x5a for call in calls)
    assert set(repair_values)==set(range(48))
    return dict(software=sw,sha256=row['sha256'],native_primary_cases=100,native_selector_cases=16,
                native_repaired_primary_cases=48,measured_functions=functions,decoded_byte_checked=decoded,
                static_function_CALLS=calls,native_repair_values=repair_values,observations=observations,
                full_caller_natively_executed=False,final_RETS_or_hardware_stack_executed=False,hardware_executed=False)


def run_all_canonical(rows):
    # This mode never rewrites guardmanifest.json or its reference artifacts.
    preserved_names=['guardmanifest.json','REPORT.md']+[name+'.json'for name in REPRESENTATIVES]+[name+'_reference.json'for name in ('B120EQ16','B120ER19','B126ER02')]
    preserved={name:digest((OUT/name).read_bytes())for name in preserved_names}
    original_reference=(ROOT/'images/stock_public_797/B120EQ16.bin').read_bytes()
    bounds=[struct.unpack_from('<II',original_reference,0xb7800+16*index)for index in range(48)]
    new_evidence={}
    for sw in ('B174DR03','B126ES01'):
        row=rows[sw];data=(ROOT/'images/stock_public_797'/(sw+'.bin')).read_bytes();assert digest(data)==row['sha256']
        primary=row['primary'];entry=int(primary['entry_file'],16)
        operands=[int(primary[key],16)for key in ('accumulator_logical','pointer_logical','count_logical')]
        before=stock_records(data,bounds);matched=sum(record['sum_matches']for record in before)
        with tempfile.TemporaryDirectory(prefix='797-stock-mismatch-repair-')as project:
            scripts=Path(project)/'scripts';scripts.mkdir();(scripts/'Probe797Groups.java').write_bytes((ROOT/'tools/ghidra/Probe797Groups.java').read_bytes())
            command=['/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless',project,'all','-import',str(ROOT/'images/stock_public_797'/(sw+'.bin')),
                     '-readOnly','-loader','BinaryLoader','-loader-baseAddr','0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(scripts),
                     '-postScript','Probe797Groups.java',hex(entry),*(hex(value)for value in operands),'all-repair']
            result=subprocess.run(command,capture_output=True,text=True,timeout=360)
        output=result.stdout+result.stderr
        expected=f'RESULT 100/100 native-primary cases passed; stock matches={matched*2} mismatches={(48-matched)*2}; 16/16 native selectors passed; 48/48 normalized repair native cases passed; source program unchanged'
        if result.returncode or 'ERROR'in output or expected not in output:
            raise RuntimeError(sw+'\n'+'\n'.join(line for line in output.splitlines()if any(key in line for key in ('ERROR','Exception','RESULT','mismatch','boundary','Probe797Groups.java:')))[-6000:])
        observations=[line.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip()for line in output.splitlines()if '.java> 'in line]
        evidence=parse_all_native(sw,row,data,observations);repair=repair_RAM_copy(data,bounds)
        for index,value in evidence['native_repair_values'].items():
            assert value['stored']==before[index]['stored']and value['calculated']==repair['repaired_checksum_values'][index]
        evidence.update(stock_checksum_status='matches'if matched==48 else'stored_table_mismatch',
                        stock_matches=matched,stock_mismatch_indices=[record['index']for record in before if not record['sum_matches']],
                        stock_checksum_fields=before,RAM_repair=repair)
        assert digest((ROOT/'images/stock_public_797'/(sw+'.bin')).read_bytes())==row['sha256']
        filename=sw+'_all_reference.json';(OUT/filename).write_text(json.dumps(evidence,indent=2)+'\n');new_evidence[sw]=evidence
        print(f'{sw}: original100 primary +16 selector; RAM-repaired48/48 native; stock {matched}/48; BIN unchanged',flush=True)
    reference_files={
        'B120EQ16':'B120EQ16_reference.json','B120ER19':'B120ER19_reference.json',
        'B126ER02':'B126ER02_reference.json','B174DR03':'B174DR03_all_reference.json',
        'B105DQ09':'B105DQ09.json','22YC041S':'22YC041S.json','B122HR91':'B122HR91.json',
        'B126ES01':'B126ES01_all_reference.json'}
    profiles=[];excluded=[]
    for sw,row in rows.items():
        primary=row['primary'];reasons=[]
        if not primary or primary['kind']!='DPP0'or primary['record_count']!=48 or primary['missing']:
            reasons.append('complete recognized 48-record DPP0 image layout not established')
        if row['observed_software_slot']is None:
            reasons.append('canonical primary-ID slot not established for available format')
        elif row['observed_software_slot']!=sw:
            reasons.append('declared ID differs from primary software ID; alias is not a new version')
        if reasons:excluded.append(dict(software=sw,reasons=reasons));continue
        references=[name for name in reference_files if primary['anchor_group_key']==rows[name]['primary']['anchor_group_key']]
        if not references:excluded.append(dict(software=sw,reasons=['no measured whole-code reference for fingerprint']));continue
        representative=references[0];reference=json.loads((OUT/reference_files[representative]).read_text())
        data=(ROOT/'images/stock_public_797'/(sw+'.bin')).read_bytes();assert digest(data)==row['sha256']and len(data)==0xd0000
        assert data[0xb8337:0xb833f]==sw.encode()
        functions=[]
        for role,function in reference['measured_functions'].items():
            start,end=int(function['start'],16),int(function['end_exclusive'],16)
            assert digest(data[start:end])==function['sha256']
            functions.append(dict(role=role,**function))
        assert all(digest(data[int(anchor['start'],16):int(anchor['end_exclusive'],16)])==anchor['sha256']for anchor in rows[representative]['primary']['candidate_anchor_windows'])
        first=struct.unpack_from('<I',data,0x1e0)[0];assert first!=0
        records=stock_records(data,bounds);matched=sum(record['sum_matches']for record in records)
        mismatch=[record for record in records if not record['sum_matches']or not record['inverse_matches']]
        repair=repair_RAM_copy(data,bounds)
        repair['native_mathematical_reference']=representative
        repair['native_repair_executed_on_this_image']=sw in new_evidence
        profile=dict(software=sw,size=len(data),identifier_offset='0xb8337',source_sha256=row['sha256'],
                     native_representative=representative,reference_function_evidence=reference_files[representative],
                     anchors=primary['candidate_anchor_windows'],full_function_anchors=functions,
                     full_function_bytes_equal_native_reference=True,algorithm_native_verified=True,
                     startup_DPP_anchor=dict(start='0x258',end_exclusive='0x268',sha256=digest(data[0x258:0x268])),
                     alternative_table_guard=dict(address='0x1e0',width_bytes=4,required='LE u32 is nonzero',observed=hex(first)),
                     table='0xb7800',bounds=[dict(start=hex(a),end=hex(z))for a,z in bounds],bounds_sha256=primary['bounds_sha256'],
                     stored_matches=matched,stock_checksum_status='matches'if not mismatch else'stored_table_mismatch',
                     stock_mismatch_indices=[record['index']for record in mismatch],stock_checksum_differences=mismatch,
                     host_RAM_repair=repair,stock_mismatch_does_not_refute_algorithm=True,
                     runtime_gate=dict(logical_source='0x0341',bypass_value='0x55',runtime_context_verified=False,
                                       hardware_check_enforcement_verified=False,stock_startup_mapping_DPP0='0x2e',
                                       stock_byte_at_startup_mapping=hex(data[0xb8341])),
                     unresolved_markup_fields=[dict(function=name,**difference)for name,function in row['functions'].items()for difference in function['byte_mismatches']],
                     purpose_or_DB_trust_upgraded=False,production_enablement_by_this_script=False,hardware_executed=False)
        profiles.append(profile)
    assert len({profile['native_representative']for profile in profiles})==8
    assert len(profiles)==42 and len(excluded)==4
    assert sum(profile['stock_checksum_status']=='stored_table_mismatch'for profile in profiles)==8
    assert all(digest((OUT/name).read_bytes())==sha for name,sha in preserved.items())
    summary=dict(canonical_profiles=42,measured_procedure_groups=8,stock_tables_matching=34,stock_tables_with_mismatch=8,excluded_alias_or_unestablished_format=4,
                 current_original_primary_cases=200,current_selector_cases=32,current_repaired_native_cases=96,
                 all_canonical_RAM_repairs_checked=42,stock_BIN_written=False,old_manifest34_unchanged=True,
                 prior_artifact_SHA256=preserved,new_production_profiles_enabled=False,hardware_verified=False)
    (OUT/'guardmanifest_all.json').write_text(json.dumps(dict(summary=summary,profiles=profiles,excluded=excluded),indent=2)+'\n')
    print(json.dumps(summary,ensure_ascii=False,indent=2))


def main():
    OUT.mkdir(exist_ok=True)
    coverage=json.loads((ROOT/'data/re/797_coverage/coverage.json').read_text())
    rows={row['software']:row for row in coverage['images']}
    parser=argparse.ArgumentParser(description=__doc__);modes=parser.add_mutually_exclusive_group();modes.add_argument('--baseline-only',action='store_true');modes.add_argument('--all-canonical',action='store_true');args=parser.parse_args()
    if args.all_canonical:
        run_all_canonical(rows)
        return
    measure_baseline_references(rows)
    if args.baseline_only:
        if (OUT/'guardmanifest.json').exists():finalize_guardmanifest()
        return
    native={}
    for sw in REPRESENTATIVES:
        row=rows[sw];primary=row['primary'];path=ROOT/'images/stock_public_797'/(sw+'.bin');data=path.read_bytes()
        assert digest(data)==row['sha256'] and len(data)==0xd0000
        entry=int(primary['entry_file'],16)
        candidates=[match.start()+max(0,entry-0x1000)for match in re.finditer(re.escape(bytes.fromhex('888088708860f3f8410347f85500ea20')),data[max(0,entry-0x1000):entry])]
        assert candidates==[entry-0x4a0]
        accumulator,pointer,count=(int(primary[key],16)for key in ('accumulator_logical','pointer_logical','count_logical'))
        assert struct.unpack_from('<H',data,entry+2)[0]==accumulator
        assert struct.unpack_from('<H',data,entry+10)[0]==pointer
        assert struct.unpack_from('<H',data,entry+18)[0]==count
        with tempfile.TemporaryDirectory(prefix='797-group-native-')as project:
            scripts=Path(project)/'scripts';scripts.mkdir();(scripts/'Probe797Groups.java').write_bytes((ROOT/'tools/ghidra/Probe797Groups.java').read_bytes())
            command=['/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless',project,'group','-import',str(path),
                     '-readOnly','-loader','BinaryLoader','-loader-baseAddr','0','-processor','C166:LE:16:default','-noanalysis',
                     '-scriptPath',str(scripts),'-postScript','Probe797Groups.java',hex(entry),hex(accumulator),hex(pointer),hex(count)]
            result=subprocess.run(command,capture_output=True,text=True,timeout=300)
        output=result.stdout+result.stderr
        expected='RESULT 100/100 native-primary cases passed; stock matches=96 mismatches=0; 16/16 native selectors passed'
        if result.returncode or 'ERROR'in output or expected not in output:
            raise RuntimeError(sw+'\n'+'\n'.join(line for line in output.splitlines()if any(key in line for key in ('ERROR','Exception','RESULT','mismatch','boundary','Probe797Groups.java:')))[-6000:])
        observations=[line.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip()for line in output.splitlines()if '.java> 'in line]
        functions={};calls=[];decoded=0
        for line in observations:
            if line.startswith('CODE '):
                _,role,address,raw,*text=line.split(' ');at=int(address,16);code=bytes.fromhex(raw);assert data[at:at+len(code)]==code;decoded+=1
            elif line.startswith('FUNCTION '):
                _,role,start,end,count_,returns=line.split();a,z=int(start,16),int(end,16)
                functions[role]=dict(start=hex(a),end_exclusive=hex(z),instructions=int(count_),terminal_returns=int(returns),sha256=digest(data[a:z]))
            elif line.startswith('FUNCTION_CALL '):
                _,role,at,target=line.split();calls.append(dict(role=role,address=hex(int(at,16)),target=hex(int(target,16))))
        assert set(functions)=={'caller','helper','selector'}
        assert decoded==sum(function['instructions']for function in functions.values())
        assert any(call['role']=='caller'and int(call['target'],16)==entry for call in calls)
        assert any(call['role']=='caller'and int(call['target'],16)==entry+0x5a for call in calls)
        report=dict(software=sw,sha256=row['sha256'],size=len(data),native_primary_cases=100,native_selector_cases=16,
                    real_RAM_operands=dict(accumulator=hex(accumulator),pointer=hex(pointer),count=hex(count)),
                    measured_functions=functions,static_function_CALLS=calls,decoded_byte_checked=decoded,
                    caller_body_natively_executed=False,helper_and_selector_bodies_natively_executed=True,
                    final_RETS_and_hardware_stack_executed=False,hardware_executed=False,
                    group_key=primary['anchor_group_key'],four_anchors=primary['candidate_anchor_windows'],observations=observations)
        (OUT/(sw+'.json')).write_text(json.dumps(report,indent=2)+'\n');native[sw]=report
        print(f'{sw}: 100 primary +16 selector; {decoded} instructions; measured complete caller/helper/selector boundaries',flush=True)
    # Baseline proofs remain untouched; use their measured code bodies as reference
    # only after explicit boundary decoding in this run or static byte comparison.
    reference_names=('B120EQ16','B120ER19','B126ER02')+REPRESENTATIVES
    references={name:rows[name]for name in reference_names}
    canonical=[];blocked=[]
    for sw,row in rows.items():
        primary=row['primary'];reasons=initial_blockers(row)
        if reasons:blocked.append(dict(software=sw,reasons=reasons));continue
        eligible=[name for name,reference in references.items()if primary['anchor_group_key']==reference['primary']['anchor_group_key']]
        if not eligible:blocked.append(dict(software=sw,reasons=['four complete anchor hashes do not match a native representative']));continue
        representative=eligible[0];reference=references[representative]
        data=(ROOT/'images/stock_public_797'/(sw+'.bin')).read_bytes();ref_data=(ROOT/'images/stock_public_797'/(representative+'.bin')).read_bytes()
        assert digest(data)==row['sha256'] and digest(ref_data)==reference['sha256']
        entry=int(primary['entry_file'],16);ref_entry=int(reference['primary']['entry_file'],16)
        function_windows={'caller':(entry-0x4a0,entry-0x200),'helper':(entry,entry+0x5a),'selector':(entry+0x5a,entry+0x148)}
        ref_windows={'caller':(ref_entry-0x4a0,ref_entry-0x200),'helper':(ref_entry,ref_entry+0x5a),'selector':(ref_entry+0x5a,ref_entry+0x148)}
        if any(data[a:z]!=ref_data[ref_windows[role][0]:ref_windows[role][1]]for role,(a,z)in function_windows.items()):
            blocked.append(dict(software=sw,reasons=['full caller/helper/selector bytes differ despite four-window fingerprint']));continue
        for candidate_anchor,ref_anchor in zip(primary['candidate_anchor_windows'],reference['primary']['candidate_anchor_windows']):
            a,z=int(candidate_anchor['start'],16),int(candidate_anchor['end_exclusive'],16);ra,rz=int(ref_anchor['start'],16),int(ref_anchor['end_exclusive'],16)
            assert data[a:z]==ref_data[ra:rz]
        profile=dict(software=sw,size=len(data),identifier_offset='0xb8337',native_representative=representative,
                     native_proof_source='current-group'if representative in native else'prior-reference',
                     reference_function_evidence=representative+('.json'if representative in native else'_reference.json'),
                     representative_group=primary['anchor_group_key'],anchors=primary['candidate_anchor_windows'],
                     full_function_anchors=[dict(role=role,start=hex(a),end_exclusive=hex(z),sha256=digest(data[a:z]))for role,(a,z)in function_windows.items()],
                     startup_DPP_anchor=dict(start='0x258',end_exclusive='0x268',sha256=digest(data[0x258:0x268])),
                     bounds=[dict(start=record['start_physical'],end=record['end_physical'])for record in primary['records']],
                     bounds_sha256=primary['bounds_sha256'],table='0xb7800',stored_matches=48,
                     markup_matched=row['markup_matched'],markup_total=row['markup_total'],
                     unresolved_markup_fields=[dict(function=name,**difference)for name,function in row['functions'].items()for difference in function['byte_mismatches']],
                     functional_recipe_effect_verified=False,DB_checked_changed=False,
                     production_enablement_by_this_script=False,hardware_executed=False)
        canonical.append(profile)
    summary=dict(native_representatives=list(native),native_primary_cases=400,native_selector_cases=112,
                 canonical_profiles=len(canonical),blocked_declared_IDs=len(blocked),
                 profiles_with_unresolved_markup=[profile['software']for profile in canonical if profile['unresolved_markup_fields']],
                 new_production_profiles_enabled=False)
    (OUT/'guardmanifest.json').write_text(json.dumps(dict(summary=summary,profiles=canonical,excluded=blocked),indent=2)+'\n')
    summary=finalize_guardmanifest()
    print(json.dumps(summary,ensure_ascii=False,indent=2))

if __name__=='__main__':
    main()
