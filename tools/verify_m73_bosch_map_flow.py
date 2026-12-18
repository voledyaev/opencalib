"""Guarded continuous I373 scheduler flow, stopping at unmodelled peripheral IO.

This is ROM-CFG execution with explicit PRIOR and ABI bridges, not pure CPU or
hardware proof. No firmware writes and no product support/trust changes.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import struct
import bisect
import tempfile

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'data/re/m73_bosch_map_flow'
GH='/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless'
SW='I373DB04'
SHA='be44fee171178b685f8ea9f9d909875f52f68ac73ae74cd0d97136aa7a1cd246'
MANUAL='https://www.keil.com/dd/docs/datashts/infineon/c166ism.pdf'
ROOTS=[0x595a,0x59fa,0x6fc66,0x6fcc8,0x6fd24,0x6fd62,0x81b28,0x856f8,
       0x29a8c,0x24f88,0x21442,0x20002,0x6002,0x5a3a,0x6bc0,0x669a,0x6736,0x3fb88,0x8d15e]
FLOW_PREFIXES=('TRACE ','DISPATCH ','AXIS_STORE ','PRIOR_BRIDGE ','CALLI_BRIDGE ',
               'WATCHDOG_UNMODELLED ','MAP_GATE ','PERIPHERAL_WAIT ','FLOW_', 'TABLE_BASE ')

def require(v,m):
    if not v:raise ValueError(m)
def sha(d):return hashlib.sha256(d).hexdigest()
def guard(d,a,n):
    require(0<=a<a+n<=len(d),'guard outside ROM')
    return dict(addr=a,size=n,sha256=sha(d[a:a+n]))

def run(path,static):
    with tempfile.TemporaryDirectory(prefix='opencalib-m73-map-flow-') as project:
        cmd=[GH,project,'flow','-import',str(path),'-readOnly','-loader','BinaryLoader',
             '-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis',
             '-scriptPath',str(ROOT/'tools/ghidra'),'-postScript','VerifyImage.java','589824',SHA,
             '-postScript','ProbeMoveFlags.java','-postScript','ProbeM73BoschMapFlow.java','controls',
             '-postScript','ProbeM73BoschMapFlow.java','flow']
        if static:cmd+=['-postScript','ProbeM73BoschMapFlow.java',*[hex(x) for x in ROOTS]]
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=240)
    raw=result.stdout+result.stderr
    require(result.returncode==0 and 'ERROR' not in raw,raw[-6000:])
    return [line.split('.java> ',1)[1].split(' (GhidraScript)',1)[0]
            for line in raw.splitlines() if '.java> ' in line]

def verify(data,lines):
    require('RESULT 42/42 move/PSW cases passed' in lines,'move controls absent')
    require('PRIOR_CONTROLS distinct=18 alias_native_failures=17 manual_bridge_checks=36 guards=36 PASS' in lines,'PRIOR evidence changed')
    controls=[line for line in lines if line.startswith('PRIOR_CONTROL ')]
    require(len(controls)==36 and sum('KNOWN_ALIAS_DEFECT' in line for line in controls)==17,'negative alias cases absent')
    flow=[line for line in lines if line.startswith(FLOW_PREFIXES)]
    dispatch=[line.split()[1] for line in flow if line.startswith('DISPATCH ')]
    require(dispatch==['6fc66','6fcc8','6fd24','6fd62'],'natural queue order differs')
    ys=[line for line in flow if line.startswith('AXIS_STORE task=6fcc8 index=1a at=f0068 ')]
    xs=[line for line in flow if line.startswith('AXIS_STORE task=6fd24 index=19 at=f0064 ')]
    require(ys and xs and flow.index(ys[-1])<flow.index(xs[-1]),'own two-axis producers not executed in scheduler order')
    axis_models=[]
    for event,address in [(xs[-1],0x5cbe6),(ys[-1],0x5cc6e)]:
        match=re.search(r'packed=([0-9a-f]+) input=([0-9a-f]+)',event)
        packed,input_=int(match[1],16),int(match[2],16)
        input_=input_-65536 if input_>=32768 else input_
        points=struct.unpack_from('<8h',data,address)
        index=max(0,min(7,bisect.bisect_right(points,input_)-1))
        fraction=0 if input_<=points[0] or index==7 else ((input_-points[index])*256)//(points[index+1]-points[index])
        expected=(index<<8)|fraction
        require(packed==expected,'axis cache differs from independent signed bracket model')
        axis_models.append(dict(inline_address=address,raw_signed_input=input_,packed=packed,expected=expected))
    require('FLOW_ROM_GUARD unchanged_outside_8000_17fff PASS' in flow,'ROM guard absent')
    require('FLOW_DPP 3b,1c,3c,3' in flow and 'TABLE_BASE ram=5:9038 relocation=0' in flow,'actual DPP/base differs')
    gate=next((line for line in flow if line.startswith('MAP_GATE ')),None)
    require(gate is not None and 'F0CF4=0' in gate,'conditional consumer gate differs')
    done=next((line for line in flow if line.startswith('FLOW_DONE ')),None)
    require(done is not None and 'status=peripheral-wait pc8D166 FF62.7=0' in done,'concrete IO boundary differs')
    require(not any(line.startswith('FLOW_RESULT ') for line in flow),'scope changed: map reached')
    rows=[];functions={};active=None
    for line in lines:
        match=re.match(r'^(?:TRACE |INS )([0-9a-f]+) ([0-9a-f]+) (.*)',line)
        if match:
            a=int(match[1],16);b=bytes.fromhex(match[2]);require(data[a:a+len(b)]==b,'listing byte mismatch')
            rows.append((a,b))
            if line.startswith('INS '):active['instructions'].append(dict(addr=a,bytes=match[2],text=match[3]))
        if line.startswith('ROOT '):active=dict(root=int(line.split()[1],16),instructions=[],calls=[],computed=[])
        elif line.startswith('CALL '):active['calls'].append(line)
        elif line.startswith('COMPUTED '):active['computed'].append(line)
        elif line.startswith('END '):
            require(len(active['instructions'])==int(line.split()[2]),'CFG instruction count differs')
            spans=[]
            for row in sorted(active['instructions'],key=lambda r:r['addr']):
                a=row['addr'];end=a+len(bytes.fromhex(row['bytes']))
                if spans and spans[-1][1]==a:spans[-1][1]=end
                else:spans.append([a,end])
            active['cfg_guards']=[guard(data,a,b-a) for a,b in spans]
            functions[hex(active['root'])]=active;active=None
    require(active is None and set(functions)==set(map(hex,ROOTS)),'critical full CFG roots absent')
    return dict(full_cfg_functions=functions,flow=flow,controls=controls,
                byte_checked_rows=len(rows),trace_unique=len({a for a,_ in rows}),
                selected_y_event=ys[-1],selected_x_event=xs[-1],axis_models=axis_models,consumer_gate=gate,stop=done)

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--reuse',action='store_true');args=parser.parse_args()
    path=ROOT/'images/stock_public_c166'/f'{SW}.bin';data=path.read_bytes();require(sha(data)==SHA,'factory source differs')
    OUT.mkdir(parents=True,exist_ok=True);artifact=OUT/f'{SW}_final.txt'
    if args.reuse:
        lines=artifact.read_text().splitlines();prior=json.loads((OUT/'result.json').read_text())
        require(prior['native_artifact_sha256']==sha(artifact.read_bytes()),'artifact SHA differs')
        replay_hash=prior['independent_replay_flow_sha256']
    else:
        lines=run(path,True);checked=verify(data,lines);replay=run(path,False)
        flow1='\n'.join(line for line in lines if line.startswith(FLOW_PREFIXES))+'\n'
        flow2='\n'.join(line for line in replay if line.startswith(FLOW_PREFIXES))+'\n'
        require(flow1==flow2,'independent project replay differs')
        replay_hash=sha(flow2.encode());artifact.write_text('\n'.join(lines)+'\n')
    checked=verify(data,lines)
    controls=['Infineon C166 manual V2.0, printed p110 / PDF p114; '+MANUAL]
    controls += [line for line in lines if line.startswith(('PRIOR_CONTROL ','PRIOR_CONTROLS ','RESULT '))]
    (OUT/'PRIOR_backend_control.txt').write_text('\n'.join(controls)+'\n')
    result=dict(software=SW,source_sha256=SHA,native_artifact_sha256=sha(artifact.read_bytes()),
        independent_replay_flow_sha256=replay_hash,manual=MANUAL,
        prior_bridge=dict(pc=0x596e,opcode='2b22',body_guard=guard(data,0x595a,0xe0),native_alias_failures=17),
        abi_bridges='physical-SP CALLS/CALLA/RETS/RET/RETI; only own guarded CALLI tables',
        watchdog_model='unmodelled reload/time at exact PC3FB8C/opcode A758A7A7; flags preserved; no reset claim',
        interrupt_model='none injected; exact ATOMIC opcodes treated as no additional effect in this isolated model',
        queue_seed=dict(E002=0x1040,E004=0x8000),signal_or_denominator_seeds=False,
        scheduler_table_guard=guard(data,0x30800,0x94),port_calli_table_guard=guard(data,0x30894,14),
        phase_calli_table_guard=guard(data,0x307f0,16),phase_calli_caller_guard=guard(data,0x44d4,24),
        critical_gate_guard=guard(data,0x286d0,0x2885a-0x286d0),peripheral_wait_guard=guard(data,0x8d15e,12),
        protected_rom_unchanged=True,completed_to_selected_map=False,hardware_executed=False,
        byte_checked_rows=checked['byte_checked_rows'],selected_y_event=checked['selected_y_event'],
        selected_x_event=checked['selected_x_event'],axis_models=checked['axis_models'],consumer_gate=checked['consumer_gate'],stop=checked['stop'],
        full_cfg_functions=checked['full_cfg_functions'])
    (OUT/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    print('I373DB04: two fresh-project replays match; real init + both axis producers; selected consumer gated; exact IO wait; hardware untested')
if __name__=='__main__':main()
