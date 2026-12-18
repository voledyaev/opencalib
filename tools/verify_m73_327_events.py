"""Read-only native producers of I327 RC07/RA01 raw diagnostic counters."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from opencalib import dtc
ROOT=Path(__file__).resolve().parents[1]
HEADLESS='/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless'


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--software',nargs='+',default=['I327RC07','I327RA01']);p.add_argument('--inspect',action='store_true');args=p.parse_args()
    inv={r['file']:r['sha256']for r in csv.DictReader((ROOT/'images/stock_public_c166/inventory.csv').open())}
    downstream=json.loads((ROOT/'data/re/m73_327_downstream/native_layouts.json').read_text())
    for sw in args.software:
        path=ROOT/f'images/stock_public_c166/{sw}.bin';data=path.read_bytes();sha=hashlib.sha256(data).hexdigest();assert sha==inv[sw+'.bin']==downstream[sw]['factory_sha256']
        guard=json.loads((ROOT/'data/re/m73_327_events/native_layouts.json').read_text())[sw]
        assert guard['factory_sha256']==sha and sw.encode('ascii')in data
        for span in guard['ranges']:
            assert hashlib.sha256(data[span['start']:span['start']+span['length']]).hexdigest()==span['sha256'],span['role']
        for span in downstream[sw]['ranges']:assert hashlib.sha256(data[span['start']:span['start']+span['length']]).hexdigest()==span['sha256']
        increments={}
        for a in [0x6d0,0x6d2,0x6cc,0x6ce]:
            pat=bytes.fromhex('d7403d00248f')+a.to_bytes(2,'little');h=[m.start()for m in re.finditer(re.escape(pat),data)if m.start()%2==0];assert len(h)==1;increments[hex(0xf4000+a)]=h[0]+4
        first_increment=min(increments.values());candidates=[]
        for prologue in [bytes.fromhex('88908880887088602804'),bytes.fromhex('889088808860')]:
            at=data.rfind(prologue,first_increment-160,first_increment)
            if at>=0:candidates.append((at,len(prologue)))
        assert len(candidates)==1;function_entry,prologue_length=candidates[0];entry=function_entry+prologue_length
        caller_hits=[i for i in range(0,0x60000-4,2)if data[i]==0xda and((data[i+1]<<16)|int.from_bytes(data[i+2:i+4],'little'))==function_entry];assert caller_hits
        diagnostic=downstream[sw]['diagnostic_entry'];call=max(increments.values())+4;assert data[call]==0xda and((data[call+1]<<16)|int.from_bytes(data[call+2:call+4],'little'))==diagnostic
        assert entry==guard['prefix_entry'] and call+4==guard['prefix_stop'] and diagnostic==guard['diagnostic_target'] and function_entry==guard['function_entry']
        layout=dtc.find_layout(data);assert layout is not None;records=dtc.read(data,layout)
        with tempfile.TemporaryDirectory(prefix='m73327-events-')as work:
            cmd=[HEADLESS,work,'audit','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(ROOT/'tools/ghidra'),'-postScript','VerifyImage.java',str(len(data)),sha]
            if not args.inspect:cmd+=['-postScript','ProbeMoveFlags.java','-postScript','ProbeM73327Events.java',hex(entry),hex(call),hex(diagnostic)]
            cmd+=['-postScript','ListAt.java',hex(function_entry),'65']
            result=subprocess.run(cmd,capture_output=True,text=True,timeout=300)
        out=result.stdout+result.stderr
        if result.returncode or'ERROR'in out:raise RuntimeError('\n'.join(l for l in out.splitlines()if'ERROR'in l or'Exception'in l or'error:'in l or'ProbeM73327Events.java:'in l))
        if not args.inspect and any(marker not in out for marker in ['RESULT 66 raw event producer cases passed;','RESULT 121 event-to-capture-to-monitor visits passed;','RESULT 42/42 move/PSW cases passed']):raise RuntimeError(out[-4000:])
        obs=[s.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip()for s in out.splitlines()if'.java> 'in s]
        for line in obs:
            m=re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s',line)
            if m:
                at=int(m[1],16);b=bytes.fromhex(m[2]);assert data[at:at+len(b)]==b
        report={'software':sw,'sha256':sha,'entry':entry,'function_entry':function_entry,'prologue_length':prologue_length,'callers':caller_hits,'stop':call+4,'raw_increment_instructions':increments,'diagnostic_call':call,'diagnostic_target':diagnostic,'own_monitors':[{'index':m.index,'codes':m.names}for m in records if 35<=m.index<=39],'observations':obs,'native_executed':not args.inspect,'full_body_guards':guard,'prefix_executed':not args.inspect,'full_event_function_executed':False,'event_source_bytes_computed_upstream':False,'hardware_call_stack_executed':False,'hardware_executed':False,'runtime_input_reachability_verified':False,'native_cases':0 if args.inspect else 187,'cpu_cases':0 if args.inspect else 42}
        suffix='.inspect'if args.inspect else ''
        (ROOT/f'data/re/m73_327_events/{sw}{suffix}.json').write_text(json.dumps(report,indent=2)+'\n');print(sw,'inspect-only' if args.inspect else '187 native +42 CPU passed',hex(entry),hex(call))


if __name__=='__main__':main()
