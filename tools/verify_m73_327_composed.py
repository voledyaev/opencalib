"""Read-only continuous I/A327 misfire composition; no product off recipe."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from audit_st10_sets import tables
ROOT=Path(__file__).resolve().parents[1]
HEADLESS='/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless'


def run_early(sw,args,inventory,layouts):
    path=ROOT/f'images/stock_public_c166/{sw}.bin';data=path.read_bytes();sha=hashlib.sha256(data).hexdigest();assert sha==inventory[sw+'.bin']
    signature=bytes.fromhex('8a0e03b08a2201a00d026f880d016e884a88f86e')
    hits=[m.start()for m in re.finditer(re.escape(signature),data)if m.start()%2==0];assert len(hits)==1
    entry=hits[0]
    ends=[m.end()+entry for m in re.finditer(rb'\x4a.\x0e.\x4a\xf8..',data[entry:entry+512])];assert len(ends)==1
    stop=ends[0]
    reads=[]
    from audit_st10_sets import READ,physical,u16,CALL
    for m in READ.finditer(data[:0x60000]):
        addr=physical(m[1][0],u16(m[4]))
        if addr in [0x601e4,0x601e6,0x6066a] and not m.start()%2:reads.append({'address':m.start(),'calibration':addr,'bytes':m[0].hex()})
    window=[r['address']-8 for r in reads if r['calibration']==0x601e6 and entry<r['address']<stop];assert len(window)==1
    secondary=[r['address'] for r in reads if r['calibration']==0x601e6 and not entry<r['address']<stop];assert len(secondary)==1
    arithmetic=[r['address']-8 for r in reads if r['calibration']==0x601e4 and not entry<r['address']<stop];assert len(arithmetic)==1
    arithmetic_stop=arithmetic[0]+data[arithmetic[0]:arithmetic[0]+64].index(bytes.fromhex('00cd'))
    ts=[t for t in tables(data)if entry<t['callsite']<stop];assert len(ts)==2
    native_calls=[]
    for t in ts:
        ms=[m for m in CALL.finditer(data[entry:stop])if entry+m.start()==t['callsite']];assert len(ms)==1
        call=entry+ms[0].end()-4;assert ((data[call+1]<<16)|u16(data,call+2))==t['helper']
        native_calls.append({'call':call,'helper':t['helper']})
    guard=layouts[sw]
    assert guard['entry']==entry and guard['window']==window[0] and guard['stop']==stop and guard['calls']==native_calls
    if guard:
        assert guard['factory_sha256']==sha
        for span in guard['ranges']:
            raw=data[span['start']:span['start']+span['length']];assert len(raw)==span['length'] and hashlib.sha256(raw).hexdigest()==span['sha256'],span['role']
    with tempfile.TemporaryDirectory(prefix='m73327-early-')as work:
        cmd=[HEADLESS,work,'audit','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(ROOT/'tools/ghidra'),'-postScript','VerifyImage.java',str(len(data)),sha]
        if not args.inspect:
            cmd+=['-postScript','ProbeMoveFlags.java','-postScript','ProbeM73327Composed.java','early',hex(entry),hex(stop),hex(window[0]),hex(secondary[0]),hex(arithmetic[0]),hex(arithmetic_stop)]
            cmd += [f"{x['call']:x}:{x['helper']:x}"for x in native_calls]
        cmd+=['-postScript','ListAt.java',hex(entry),'116',hex(secondary[0]),'8',hex(arithmetic[0]),'16']
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=300)
    output=result.stdout+result.stderr
    if result.returncode or 'ERROR'in output:raise RuntimeError('\n'.join(l for l in output.splitlines()if'ERROR'in l or'Exception'in l or'ProbeM73327Composed.java:'in l))
    if not args.inspect and ('RESULT 42/42 move/PSW cases passed'not in output or 'RESULT 192 early continuous cases passed;'not in output or 'RESULT 3 early sequential visits passed'not in output or 'RESULT 9 early signed-gate boundary cases passed'not in output or 'RESULT 33 early secondary consumer cases passed'not in output):raise RuntimeError(output[-5000:])
    obs=[s.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip()for s in output.splitlines()if'.java> 'in s]
    for line in obs:
        m=re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s',line)
        if m:
            at=int(m[1],16);raw=bytes.fromhex(m[2]);assert data[at:at+len(raw)]==raw
    report={'software':sw,'kind':'early','sha256':sha,'entry':entry,'window':window[0],'stop':stop,'descriptor_calls':ts,'native_calls':native_calls,'calibration_reads':reads,'secondary_upper':secondary[0],'arithmetic':arithmetic[0],'arithmetic_stop':arithmetic_stop,'observations':obs,'full_body_guards':guard,'native_cases':0 if args.inspect else 237,'cpu_cases':0 if args.inspect else 42,'continuous_source_window_joint_executed':not args.inspect,'product_recipe_proposed':False,'runtime_input_reachability_verified':False,'hardware_executed':False}
    suffix='.inspect' if args.inspect else ''
    (ROOT/f'data/re/m73_327_composed/{sw}{suffix}.json').write_text(json.dumps(report,indent=2)+'\n')
    print(sw,'early inspect-only' if args.inspect else 'early 237 native +42 CPU passed',hex(entry),hex(stop))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inspect',action='store_true')
    parser.add_argument('--software',nargs='+',default=['I327RC07','A327RC07','I327RD08','A327RD08','I327RA01','I327RA02','I327RB06','A327RA02','A327RB06'])
    args=parser.parse_args()
    inv={r['file']:r['sha256']for r in csv.DictReader((ROOT/'images/stock_public_c166/inventory.csv').open())}
    layouts=json.loads((ROOT/'data/re/m73_327_composed/native_layouts.json').read_text())
    for sw in args.software:
        if sw in ['I327RA01','I327RA02','I327RB06','A327RA02','A327RB06']:
            run_early(sw,args,inv,layouts)
            continue
        guard=layouts[sw]
        path=ROOT/f'images/stock_public_c166/{sw}.bin';data=path.read_bytes();sha=hashlib.sha256(data).hexdigest();assert sha==inv[sw+'.bin']
        assert sha==guard['factory_sha256'], 'factory SHA changed'
        for span in guard['ranges']:
            raw=data[span['start']:span['start']+span['length']]
            assert len(raw)==span['length'] and hashlib.sha256(raw).hexdigest()==span['sha256'], span['role']
        pattern=bytes.fromhex('d7403d00f2f66200d740180042f6e6019d026f880d016e884a88f86ed7403d00f2f66200d740180042f6e401fd026f880d016e884a88f86f')
        hits=[m.start()for m in re.finditer(re.escape(pattern),data)if m.start()%2==0];assert len(hits)==1
        entry=hits[0];joint=entry+298;assert data[joint:joint+8]==bytes.fromhex('9af82fe09af82df0')
        assert entry==guard['entry'] and joint==guard['joint']
        calls=[t for t in tables(data)if entry<=t['callsite']<joint]
        assert len(calls)==1 and calls[0]['helper']==guard['helper']
        assert data[guard['call']]==0xda and ((data[guard['call']+1]<<16)|int.from_bytes(data[guard['call']+2:guard['call']+4],'little'))==guard['helper']
        source_calls=[t for t in tables(data)if entry-64<=t['callsite']<entry]
        assert len(source_calls)==1 and source_calls[0]['helper']==guard['source_helper']
        assert data[guard['source_call']]==0xda and ((data[guard['source_call']+1]<<16)|int.from_bytes(data[guard['source_call']+2:guard['source_call']+4],'little'))==guard['source_helper']
        with tempfile.TemporaryDirectory(prefix='m73327-composed-')as work:
            cmd=[HEADLESS,work,'audit','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(ROOT/'tools/ghidra'),'-postScript','VerifyImage.java',str(len(data)),sha]
            if not args.inspect:
                cmd+=['-postScript','ProbeMoveFlags.java','-postScript','ProbeM73327Composed.java',hex(entry),hex(joint)]
            cmd+=['-postScript','ListAt.java',hex(entry-64),'170']
            result=subprocess.run(cmd,capture_output=True,text=True,timeout=300)
        output=result.stdout+result.stderr
        if result.returncode or 'ERROR' in output:raise RuntimeError('\n'.join(line for line in output.splitlines() if 'ERROR' in line or 'Exception' in line or 'ProbeM73327Composed.java:' in line))
        if not args.inspect:
            if 'RESULT 336 continuous misfire cases passed; permitted=116 bypassOutside=72' not in output or 'RESULT 42/42 move/PSW cases passed' not in output or 'RESULT 96 source-derived continuous cases passed;' not in output or 'RESULT 3 sequential source visits passed;' not in output:
                raise RuntimeError('native/CPU controls missing\n'+output[-6000:])
        obs=[s.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip()for s in output.splitlines()if '.java> 'in s]
        for line in obs:
            m=re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s',line)
            if m:
                at=int(m[1],16);raw=bytes.fromhex(m[2]);assert data[at:at+len(raw)]==raw
        report={'software':sw,'sha256':sha,'entry':entry,'joint':joint,'stop':joint+224,'body_sha256':hashlib.sha256(data[entry:joint+224]).hexdigest(),'descriptor_calls':calls,'source_descriptor_calls':source_calls,'observations':obs,'inspect_only':args.inspect,'full_body_guards':guard,'native_cases':0 if args.inspect else 435,'gap_cases':0 if args.inspect else 336,'source_cases':0 if args.inspect else 96,'sequential_visits':0 if args.inspect else 3,'cpu_cases':0 if args.inspect else 42,'continuous_window_gap_joint_executed':not args.inspect,'injections_only_before_entry':True,'hardware_call_stack_executed':False,'runtime_input_reachability_verified':False,'hardware_executed':False,'product_recipe_proposed':False}
        suffix='.inspect' if args.inspect else ''
        (ROOT/f'data/re/m73_327_composed/{sw}{suffix}.json').write_text(json.dumps(report,indent=2)+'\n')
        print(sw, 'inspect-only' if args.inspect else '435 native + 42 CPU passed', hex(entry),hex(joint))


if __name__=='__main__':main()
