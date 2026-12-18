"""Inspect the M73 off-map edit and execute native adsorber transitions.

Both the real in-function order and an explicitly reordered research control.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from opencalib import markup,checksum

ROOT=Path(__file__).resolve().parents[1]
HEADLESS=Path('/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless')


def inventory(data):
    params=checksum.find_params(data);target=0x85fbc;lo=target;hi=target+1
    while lo>0 and data[lo-1]==255:lo-=1
    while hi<len(data) and data[hi]==255:hi+=1
    loops=checksum._find_routine_c166(data)
    containing=[{'pc':pc,'page':pg,'start':pg*0x4000,'end_exclusive':pg*0x4000+limit+1} for pc,pg,limit in loops if pg*0x4000<=target<=pg*0x4000+limit]
    changes=[];baseline=checksum.expected(data,params)
    for address in (0x65fbc,0x85fbc):
        changed=bytearray(data);changed[address]=0;after=checksum.expected(changed,params)
        delta=(int.from_bytes(after[:2],'little')-int.from_bytes(baseline[:2],'little'))&65535
        assert delta==(-data[address])&65535
        changes.append({'address':address,'before':data[address],'after':0,'expected_checksum_before':baseline.hex(),'expected_checksum_after':after.hex(),'sum_delta_mod65536':delta})
    direct=[]
    pattern=re.compile(rb'\xd7\x40(.)\x00[\xf2\xf3\xc2\x42\x43]([\xf0-\xff])(..)',re.S)
    for m in pattern.finditer(data[:0x60000]):
        physical=(m[1][0]<<14)|(int.from_bytes(m[3],'little')&0x3fff)
        if m.start()%2==0 and physical==target:direct.append(m.start())
    far=[]
    for at in range(0,len(data)-3,2):
        off,pg=int.from_bytes(data[at:at+2],'little'),int.from_bytes(data[at+2:at+4],'little')
        if pg<=0x3f and (pg<<14)|(off&0x3fff)==target:far.append(at)
    return {'target':target,'physical_mapping':'file offset in the base-zero ST10 import; hardware map not independently tested','stock_byte':data[target],'ff_run_start':lo,'ff_run_end_exclusive':hi,'checksum_field':params.field,'checksum_ranges':params.routine,'checksum_loops_containing_target':containing,'single_edit_checksum_effects':changes,'simple_extp_literal_candidates':direct,'packed_far_pointer_candidates':far,'reference_search_excludes_computed_and_runtime_accesses':True,'region_type':'contiguous FF fill in this stock image; intended runtime role unknown'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--headless',type=Path,default=HEADLESS)
    p.add_argument('--software',nargs='+',default=['I303CE05'])
    p.add_argument('--out',type=Path,default=ROOT/'data/re/m73_adsorber_transition')
    args=p.parse_args();args.out.mkdir(parents=True,exist_ok=True)
    for sw in args.software:
        path=ROOT/'images/stock_public_c166'/f'{sw}.bin';data=path.read_bytes();sha=hashlib.sha256(data).hexdigest()
        prior=json.loads((ROOT/'data/re/st10_aux_sets'/f'{sw}.json').read_text());assert prior['sha256']==sha
        a=prior['addresses'];call=a['map_callsite'];entry=call-16;master=a['adsorber_enable'];end=master+164
        if data[entry:entry+8]!=bytes.fromhex('8890888088708860') or data[end:end+2]!=bytes.fromhex('db00'):raise ValueError('main function boundaries changed')
        state=int.from_bytes(data[master+146:master+148],'little');branch_flags=0xfd00+2*data[master+150]
        if data[master+144:master+146]!=bytes.fromhex('f6f7') or data[master+148:master+150]!=bytes.fromhex('4af8'):raise ValueError('transition storage layout changed')
        if [int.from_bytes(data[at:at+2],'little') for at in (0x606de,0x60716)]!=[20,256]:raise ValueError('smoothing constants changed')
        quantity=0xf4000|int.from_bytes(data[master-98:master-96],'little');mirror=0xf4000|int.from_bytes(data[master-90:master-88],'little')
        if data[master-100:master-98]!=bytes.fromhex('f6f6') or data[master-92:master-90]!=bytes.fromhex('f6f9'):raise ValueError('RAM quantity layout changed')
        call_pattern=bytes([0xda,entry>>16])+(entry&0xffff).to_bytes(2,'little')
        direct_callers=[at for at in range(0,0x60000-3,2) if data[at:at+4]==call_pattern]
        edits=markup.get(sw)['functions']['adsorber']['edits'];assert len(edits)==61 and all(data[e['addr']]==e['stock'] for e in edits)
        assert any(e['addr']==0x85fbc and e['off']==0 for e in edits) and not any(e['addr']==0x65fbc for e in edits)
        patch=','.join(f"{e['addr']:x}:{e['off']:x}" for e in edits);inv=inventory(data)
        params=[entry,master,end,call,a['map_helper'],state,a['counter1'],a['counter2']]
        with tempfile.TemporaryDirectory(prefix='opencalib-m73-ads-transition-') as project:
            cmd=[str(args.headless),project,'audit','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(ROOT/'tools/ghidra'),'-postScript','VerifyImage.java',str(len(data)),sha,'-postScript','ProbeMoveFlags.java','-postScript','ProbeM73AdsorberTransition.java',*map(hex,params),patch,hex(branch_flags),hex(quantity),hex(mirror),'-postScript','ListAt.java',hex(entry),'12',hex(call+28),'12',hex(master),'24',hex(master+140),'9',hex(inv['checksum_loops_containing_target'][0]['pc']),'8']
            result=subprocess.run(cmd,capture_output=True,text=True,timeout=300)
        output=result.stdout+result.stderr
        if result.returncode or 'ERROR' in output or 'RESULT 192 M73 adsorber transition steps passed' not in output or 'RESULT 42/42 move/PSW cases passed' not in output:
            raise RuntimeError(sw+': probe failed\n'+'\n'.join(s for s in output.splitlines() if 'ERROR' in s or 'Exception' in s or 'ProbeM73AdsorberTransition.java>' in s)[-6000:])
        obs=[s.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip() for s in output.splitlines() if '.java> ' in s]
        for s in obs:
            m=re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s',s)
            if m:
                at=int(m[1],16);raw=bytes.fromhex(m[2]);assert data[at:at+len(raw)]==raw
        report={'software':sw,'sha256':sha,'cases':234,'transition_steps':192,'cpu_cases':42,'entry':entry,'master_entry':master,'stop_before_rets':end,'state_address':state,'branch_flag_word':branch_flags,'quantity_address':quantity,'mirror_address':mirror,'direct_call_candidates':direct_callers,'inventory':inv,'observations':obs,'native_map_before_master_body_executed':True,'master_first_is_explicit_reordered_control':True,'hardware_peripheral_model_executed':False,'hardware_call_stack_executed':False,'runtime_state_reachability_verified':False}
        (args.out/f'{sw}.json').write_text(json.dumps(report,indent=2)+'\n');print(f'{sw}: 234/234 passed',flush=True)


if __name__=='__main__':main()
