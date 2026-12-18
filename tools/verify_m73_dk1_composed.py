"""Execute the continuous M73 DK1 permission function with all recipe ROM edits.

Native CALLS/RETS are validated explicit PC bridges; no hardware call stack.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from opencalib import markup
from audit_st10_sets import tables,CALL,physical,u16

ROOT=Path(__file__).resolve().parents[1]
HEADLESS=Path('/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--headless',type=Path,default=HEADLESS)
    p.add_argument('--software',nargs='+',default=[f'{a}303{b}' for a in 'IA' for b in ('CD04','CE05','CF06')])
    p.add_argument('--out',type=Path,default=ROOT/'data/re/m73_dk1_composed')
    args=p.parse_args();args.out.mkdir(parents=True,exist_ok=True)
    for sw in args.software:
        path=ROOT/'images/stock_public_c166'/f'{sw}.bin';data=path.read_bytes();sha=hashlib.sha256(data).hexdigest()
        prior=json.loads((ROOT/'data/re/m73_consumers'/f'{sw}.json').read_text());assert sha==prior['sha256']
        timer=prior['consumers'][1]+24;end=timer+328
        entry=data.rfind(bytes.fromhex('8880d7401800c2fde400'),prior['consumers'][0]-0x200,prior['consumers'][0])
        if entry<0 or data[end:end+2]!=bytes.fromhex('db00'):raise ValueError('main boundaries changed')
        native_tables=[t for t in tables(data) if entry<t['callsite']<end]
        if len(native_tables)==4:
            # CF06's byte-output interpolator saves r6 and has a shared epilogue.
            # Its prologue differs from the legacy audit signature; accept only
            # this measured layout, not an arbitrary unclassified helper.
            all_calls=list(CALL.finditer(data[entry:end]))
            if len(all_calls)!=5:raise ValueError('five native calls required')
            m=all_calls[2];helper=(m[4][0]<<16)|u16(m[5])
            prefix=bytes.fromhex('8860f03edc5dd4ec0200d4fc0400dc5dd41c0600d42c0800dc4fa98e41868d04dc42a981ea00')
            if data[helper:helper+len(prefix)]!=prefix:raise ValueError('unknown byte helper')
            descriptor=physical(u16(m[2]),u16(m[1]));n=u16(data,descriptor)
            axis=physical(u16(data,descriptor+4),u16(data,descriptor+2))
            values=physical(u16(data,descriptor+8),u16(data,descriptor+6))
            if (n,axis,values)!=(5,0x6595a,0x6595f):raise ValueError('byte descriptor changed')
            native_tables.append({'callsite':entry+m.start(),'descriptor':descriptor,'helper':helper,'kind':'1D_u8_axis_u8_values_r6_saved','axis':axis,'count':n,'axis_width':1,'value_width':1,'axis_values':list(data[axis:axis+n]),'values':values})
            native_tables.sort(key=lambda t:t['callsite'])
        if len(native_tables)!=5:raise ValueError('five native curve calls required')
        bridges=[];rows=[]
        for t in native_tables:
            candidates=[m for m in CALL.finditer(data[entry:end]) if entry+m.start()==t['callsite']]
            if len(candidates)!=1:raise ValueError('callsite ambiguous')
            call=entry+candidates[0].end()-4
            if data[call]!=0xda or ((data[call+1]<<16)|u16(data,call+2))!=t['helper']:raise ValueError('CALL bytes mismatch')
            rows.append(':'.join(f'{a:x}' for a in (t['descriptor'],t['callsite']+20,call,t['helper'])))
            bridges.append({'call':call,'helper':t['helper'],'return':call+4})
        edits=markup.get(sw)['functions']['dk1']['edits']
        if len(edits)!=60 or any(data[e['addr']]!=e['stock'] for e in edits):raise ValueError('60 stock edits required')
        patch=','.join(f"{e['addr']:x}:{e['off']:x}" for e in edits)
        with tempfile.TemporaryDirectory(prefix='opencalib-m73-dk1-composed-') as project:
            cmd=[str(args.headless),project,'audit','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(ROOT/'tools/ghidra'),'-postScript','VerifyImage.java',str(len(data)),sha,'-postScript','ProbeMoveFlags.java','-postScript','ProbeM73Dk1Composed.java',hex(entry),hex(end),hex(timer),*rows,patch,'-postScript','ListAt.java',hex(entry),'34',hex(timer-238),'40',hex(timer),'16',hex(native_tables[4]['callsite']+20),'22',hex(timer+248),'24']
            result=subprocess.run(cmd,capture_output=True,text=True,timeout=300)
        output=result.stdout+result.stderr
        if result.returncode or 'ERROR' in output or not re.search(r'RESULT 576 M73 DK1 composed cases passed; stockEnabled=\d+ recipeEnabled=0',output) or 'RESULT 42/42 move/PSW cases passed' not in output:
            raise RuntimeError(sw+': probe failed\n'+'\n'.join(s for s in output.splitlines() if 'ERROR' in s or 'Exception' in s or 'ProbeM73Dk1Composed.java>' in s)[-7000:])
        obs=[s.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip() for s in output.splitlines() if '.java> ' in s]
        for s in obs:
            m=re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s',s)
            if m:
                at=int(m[1],16);raw=bytes.fromhex(m[2]);assert data[at:at+len(raw)]==raw
        report={'software':sw,'sha256':sha,'cases':618,'native_cases':576,'cpu_cases':42,'entry':entry,'stop_before_rets':end,'bridges':bridges,'curve_tables':native_tables,'observations':obs,'all_60_recipe_rom_edits_loaded':True,'variants':['stock','recipe','research_control_only_three_thermal_thresholds_restored'],'continuous_permission_function_executed':True,'full_ecu_controller_executed':False,'hardware_executed':False,'hardware_call_stack_executed':False,'runtime_input_reachability_verified':False,'injections_only_before_entry':True}
        (args.out/f'{sw}.json').write_text(json.dumps(report,indent=2)+'\n');print(f'{sw}: 618/618 passed',flush=True)


if __name__=='__main__':main()
