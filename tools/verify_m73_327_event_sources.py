"""Own upstream producers of I327 event mask/mode, read-only."""
import argparse
import hashlib
import json
from pathlib import Path
from audit_st10_sets import tables
import re
import subprocess
import shutil
import tempfile
ROOT=Path(__file__).resolve().parents[1]
HEADLESS='/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless'


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--software',nargs='+',default=['I327RC07','I327RA01']);p.add_argument('--inspect',action='store_true');a=p.parse_args()
    outdir=ROOT/'data/re/m73_327_event_sources'
    old=json.loads((ROOT/'data/re/m73_327_events/event_flow/native_layouts.json').read_text())
    for sw in a.software:
        path=ROOT/f'images/stock_public_c166/{sw}.bin';data=path.read_bytes();sha=hashlib.sha256(data).hexdigest();assert sha==old[sw]['factory_sha256'];source=0x50000
        callsite=0x1cc78 if sw=='I327RC07'else 0x1c9aa
        assert data[callsite:callsite+4]==bytes.fromhex('da050000')and data[callsite+4]==0xda and((data[callsite+5]<<16)|int.from_bytes(data[callsite+6:callsite+8],'little'))==old[sw]['entry']
        guard=json.loads((outdir/'native_layouts.json').read_text())[sw];assert guard['factory_sha256']==sha and guard['call_pair']==callsite
        for span in guard['ranges']:
            assert hashlib.sha256(data[span['start']:span['start']+span['length']]).hexdigest()==span['sha256'],span['role']
        expected_calls=','.join(f"{c['call']:x}:{c['target']:x}"for c in guard['calls'])
        primitive=next(g['entry']for g in old[sw]['graphs']if g['role'].startswith('callee_2f'))
        phase_signature=bytes.fromhex('d7403d00f3f231013d05e114d7403d00f7f49305')
        phases=[m.start()for m in re.finditer(re.escape(phase_signature),data)];assert len(phases)==1;mode=phases[0]
        source_end=0x51826 if sw=='I327RC07'else 0x51754
        threshold_reads=[m.start()+0x50004 for m in re.finditer(rb'\xd7\x40\x3d\x00\xf2[\xf0-\xff]\x44\x04',data[0x50000:source_end])];assert len(threshold_reads)==1;metric_read=threshold_reads[0]
        own_tables=[t for t in tables(data)if 0x50000<t['callsite']<source_end];assert len(own_tables)==1;window_pc=own_tables[0]['callsite'];assert data[window_pc-4:window_pc-1]==bytes.fromhex('4a88f8');window_bit=data[window_pc-1]&15
        divide_signature=bytes.fromhex('88202b2b3d10f6f50efe5baa');source_targets={(data[i+1]<<16)|int.from_bytes(data[i+2:i+4],'little')for i in range(source,source_end-4,2)if data[i]==0xda};divides=[m.start()for m in re.finditer(re.escape(divide_signature),data)if m.start()in source_targets];assert len(divides)==1;divide=divides[0]
        switch_ranges=','.join(f"{t['values']:x}:{t['values']+t['count']*t['value_width']:x}"for t in old[sw]['tables'])
        with tempfile.TemporaryDirectory(prefix='m73327-sources-')as work:
            scripts=Path(work)/'scripts';scripts.mkdir()
            script_hashes={}
            for name in ['ProbeM73327EventSources.java','VerifyImage.java','ProbeMoveFlags.java']:
                original=ROOT/'tools/ghidra'/name;copied=scripts/name;shutil.copyfile(original,copied)
                script_hashes[name]=hashlib.sha256(copied.read_bytes()).hexdigest()
            assert sorted(p.name for p in scripts.iterdir())==sorted(script_hashes)
            cmd=[HEADLESS,work,'audit','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(scripts),'-postScript','VerifyImage.java',str(len(data)),sha,'-postScript','ProbeMoveFlags.java','-postScript','ProbeM73327EventSources.java',hex(source),hex(primitive),hex(callsite),hex(mode),str(a.inspect).lower(),hex(metric_read),hex(window_pc),str(window_bit),hex(divide),switch_ranges,expected_calls]
            r=subprocess.run(cmd,capture_output=True,text=True,timeout=300)
        output=r.stdout+r.stderr
        if r.returncode or any('ERROR'in line and not('Emulation failure at '+format(divide+10,'06x') in line and 'Remainder by 0'in line and 'EXPECTED_ZERO_BLOCK'in output)for line in output.splitlines()):raise RuntimeError('\n'.join(l for l in output.splitlines()if'ERROR'in l or'Exception'in l or'error:'in l or'ProbeM73327EventSources.java:'in l))
        if not a.inspect:
            required=['RESULT 42/42 move/PSW cases passed','RESULT 6 own phase-writer controls passed;','RESULT 12 full source-event RAM controls passed','RESULT 4 metric-measurement/boundary pairs passed','RESULT 4 factory ROM window boundary pairs passed','RESULT 3 divisor boundary controls passed;','RESULT 40 full source-event-diagnostic history pairs passed;']
            assert all(marker in output for marker in required),'native control markers missing'
        obs=[l.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip()for l in output.splitlines()if'.java> 'in l]
        for line in obs:
            m=re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s',line)
            if m:
                at=int(m[1],16);raw=bytes.fromhex(m[2]);assert data[at:at+len(raw)]==raw
        for name,digest in script_hashes.items():assert hashlib.sha256((ROOT/'tools/ghidra'/name).read_bytes()).hexdigest()==digest,'script changed during run'
        report={'isolated_script_path':True,'executed_script_sha256':script_hashes,'runner_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'software':sw,'sha256':sha,'source_entry':source,'call_pair':callsite,'event_entry':old[sw]['entry'],'mode_listing_entry':mode,'observations':obs,'native_executed':not a.inspect,'native_cases':0 if a.inspect else 69,'complete_source_event_pairs':0 if a.inspect else 62,'phase_control_cases':0 if a.inspect else 6,'zero_divisor_negative_case':not a.inspect,'cpu_cases':0 if a.inspect else 42,'full_body_guards':guard,'factory_rom_changed':False,'full_source_executed':not a.inspect,'full_event_executed':not a.inspect,'full_phase_handler_executed':False,'phase_to_call_pair_pc_gap':True,'target_fields_injected_between_scopes':False,'runtime_entry_reachability_verified':False,'hardware_executed':False}
        suffix='.inspect'if a.inspect else ''
        (outdir/f'{sw}{suffix}.json').write_text(json.dumps(report,indent=2)+'\n');print(sw,'inspect-only'if a.inspect else '69 native controls/cycles +42 CPU passed;62 complete source-event pairs')


if __name__=='__main__':main()
