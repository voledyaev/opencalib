"""Full I327 event routines and native histories, including their real tail."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
ROOT=Path(__file__).resolve().parents[1]
HEADLESS='/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless'


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--software',nargs='+',default=['I327RC07','I327RA01']);p.add_argument('--inspect',action='store_true');a=p.parse_args()
    outdir=ROOT/'data/re/m73_327_events/event_flow';outdir.mkdir(exist_ok=True)
    for sw in a.software:
        old=json.loads((ROOT/f'data/re/m73_327_events/{sw}.json').read_text());path=ROOT/f'images/stock_public_c166/{sw}.bin';data=path.read_bytes();sha=hashlib.sha256(data).hexdigest();assert sha==old['sha256']
        guard=json.loads((outdir/'native_layouts.json').read_text())[sw]
        assert guard['factory_sha256']==sha and guard['entry']==old['function_entry']
        for span in guard['ranges']:
            assert hashlib.sha256(data[span['start']:span['start']+span['length']]).hexdigest()==span['sha256'],span['role']
        expected_calls=','.join(f"{c['call']:x}:{c['target']:x}"for c in guard['calls'])
        prefix=json.loads((ROOT/'data/re/m73_327_composed/native_layouts.json').read_text())[sw];helper=prefix['source_helper']if'source_helper'in prefix else prefix['calls'][0]['helper']
        with tempfile.TemporaryDirectory(prefix='m73327-full-event-')as work:
            cmd=[HEADLESS,work,'audit','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(ROOT/'tools/ghidra'),'-postScript','VerifyImage.java',str(len(data)),sha,'-postScript','ProbeMoveFlags.java','-postScript','ProbeM73327EventFlow.java',hex(old['function_entry']),hex(helper),str(a.inspect).lower(),expected_calls]
            r=subprocess.run(cmd,capture_output=True,text=True,timeout=300)
        output=r.stdout+r.stderr
        if r.returncode or'ERROR'in output:raise RuntimeError('\n'.join(l for l in output.splitlines()if'ERROR'in l or'Exception'in l or'error:'in l or'ProbeM73327EventFlow.java:'in l))
        if not a.inspect:
            required=['RESULT 42/42 move/PSW cases passed','RESULT 3 full-function pilot returns passed','RESULT 12 real tail reset returns passed;','RESULT 121 full-function history returns passed;']
            if sw=='I327RC07':required.append('RESULT 200 full-function secondary-window visits passed;')
            assert all(marker in output for marker in required),'full-flow positive controls missing'
        obs=[l.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip()for l in output.splitlines()if'.java> 'in l]
        for line in obs:
            m=re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s',line)
            if m:
                at=int(m[1],16);raw=bytes.fromhex(m[2]);assert data[at:at+len(raw)]==raw
        report={'software':sw,'sha256':sha,'entry':old['function_entry'],'observations':obs,'inspect_only':a.inspect,'hardware_executed':False,'full_function_executed':not a.inspect,'tail_executed':not a.inspect,'hardware_call_stack_executed':False,'runtime_input_reachability_verified':False,'native_returns':0 if a.inspect else (336 if sw=='I327RC07'else 136),'cpu_cases':0 if a.inspect else 42,'full_body_guards':guard}
        suffix='.inspect'if a.inspect else ''
        (outdir/f'{sw}{suffix}.json').write_text(json.dumps(report,indent=2)+'\n');print(sw,'inspect-only'if a.inspect else f"{report['native_returns']} full returns +42 CPU passed")


if __name__=='__main__':main()
