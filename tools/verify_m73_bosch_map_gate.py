"""I373DB04 gate-source proof, keeping unit prefixes distinct from controller flow."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'data/re/m73_bosch_map_gate'
GH='/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless'
SHA='be44fee171178b685f8ea9f9d909875f52f68ac73ae74cd0d97136aa7a1cd246'
ROOTS=[0x1d40a,0x22fae,0x29a2a,0x40030,0x4c854,0x8d20c,0x8d274,0x58d8,
       0x6fce6,0x6fd04,0x6fd42,0x6fd68,0x22fa8]
sys.path.insert(0,str(ROOT/'src'))
from opencalib import checksum_m73_crc as crc

def require(v,m):
    if not v:raise ValueError(m)
def sha(d):return hashlib.sha256(d).hexdigest()
def guard(d,a,n):
    require(0<=a<a+n<=len(d),'guard outside ROM')
    return dict(addr=a,size=n,sha256=sha(d[a:a+n]))

def native(path,static):
    with tempfile.TemporaryDirectory(prefix='opencalib-bosch-gate-') as temp:
        scripts=Path(temp)/'scripts';scripts.mkdir()
        for name in ['ProbeM73BoschMapGate.java','VerifyImage.java','ProbeMoveFlags.java']:
            shutil.copyfile(ROOT/'tools/ghidra'/name,scripts/name)
        cmd=[GH,temp,'gate','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0',
             '-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(scripts),
             '-postScript','VerifyImage.java','589824',SHA,'-postScript','ProbeMoveFlags.java',
             '-postScript','ProbeM73BoschMapGate.java','controls',
             '-postScript','ProbeM73BoschMapGate.java','timer',
             '-postScript','ProbeM73BoschMapGate.java','flow','counter',
             '-postScript','ProbeM73BoschMapGate.java','flow','upstream17',
             '-postScript','ProbeM73BoschMapGate.java','flow','baseline']
        if static:cmd+=['-postScript','ProbeM73BoschMapGate.java',*[hex(a) for a in ROOTS]]
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=300)
    raw=result.stdout+result.stderr
    require(result.returncode==0 and 'ERROR' not in raw,raw[-6000:])
    return [s.split('.java> ',1)[1].split(' (GhidraScript)',1)[0]
            for s in raw.splitlines() if '.java> ' in s]

def inspect(data,lines,need_cfg=True):
    require('RESULT 42/42 move/PSW cases passed' in lines,'MOV controls absent')
    require('PRIOR_CONTROLS distinct=18 alias_native_failures=17 manual_bridge_checks=36 guards=36 PASS' in lines,'PRIOR evidence differs')
    require(any(l.startswith('TIMER_PROOF native_invocations=100 ') and l.endswith(' PASS') for l in lines),'periodic request proof absent')
    for needle in ['COUNTER_PROOF stock_signal93_inside41_123 dt2 counter0 first_factor0',
                   'CAC_PRODUCER native_leaf=1DA36..1DA4A F0C36=3750 ROM7298C=150 F0CAC=0',
                   'ENABLE_PREFIX n=149 F2374=149 F0E80=0',
                   'ENABLE_PREFIX n=150 F2374=150 F0E80=1',
                   'ENABLE_PROOF native_prefix_iterations=150 inclusive_threshold150',
                   'DIVLU_UNDEFINED pc414F8 divisorF04FE=0',
                   'FLOW_DONE status=peripheral-wait pc8D166 FF62.7=0']:
        require(any(l.startswith(needle) for l in lines),'missing result '+needle)
    require(not any(l.startswith('FLOW_RESULT ') for l in lines),'scope changed: full selected map reached')
    checked=0;functions={};active=None
    for line in lines:
        m=re.match(r'^(?:TRACE |INS )([0-9a-f]+) ([0-9a-f]+) (.*)',line)
        if m:
            a=int(m[1],16);b=bytes.fromhex(m[2]);require(data[a:a+len(b)]==b,'listing differs from factory ROM');checked+=1
            if line.startswith('INS '):active['instructions'].append(dict(addr=a,bytes=m[2],text=m[3]))
        if line.startswith('ROOT '):active=dict(root=int(line.split()[1],16),instructions=[],calls=[],computed=[])
        elif line.startswith('CALL '):active['calls'].append(line)
        elif line.startswith('COMPUTED '):active['computed'].append(line)
        elif line.startswith('END '):
            require(len(active['instructions'])==int(line.split()[2]),'CFG count differs');spans=[]
            for row in sorted(active['instructions'],key=lambda r:r['addr']):
                a=row['addr'];b=a+len(bytes.fromhex(row['bytes']))
                if spans and spans[-1][1]==a:spans[-1][1]=b
                else:spans.append([a,b])
            active['cfg_guards']=[guard(data,a,b-a) for a,b in spans]
            functions[hex(active['root'])]=active;active=None
    if need_cfg:require(set(functions)==set(map(hex,ROOTS)) and active is None,'source full CFG roots missing')
    return checked,functions

def direct_refs(data,address):
    # Byte candidates are checked against native/full CFG where available;
    # this inventory cannot exclude computed pointer/copy aliases.
    reads=[];writes=[]
    for m in re.finditer(re.escape(address.to_bytes(2,'little')),data):
        a=m.start()-2
        if m.start()%2 or a<0:continue
        code=data[a:a+4]
        if code[0] in (0xf6,0xf7):writes.append(guard(data,a,4))
        elif code[0] in (0xf2,0xf3):reads.append(guard(data,a,4))
    return dict(read_candidates=reads,write_candidates=writes,computed_aliases_excluded=False)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--reuse',action='store_true');args=ap.parse_args()
    path=ROOT/'images/stock_public_c166/I373DB04.bin';data=path.read_bytes();require(sha(data)==SHA,'factory source differs')
    profile=crc.params(data);require(profile.software=='I373DB04' and not crc.verify(data,profile),'canonical CRC profile differs')
    OUT.mkdir(parents=True,exist_ok=True);artifact=OUT/'I373DB04_final.txt'
    if args.reuse:
        prior=json.loads((OUT/'result.json').read_text());require(sha(artifact.read_bytes())==prior['artifact_sha256'],'artifact SHA differs')
        lines=artifact.read_text().splitlines();replay_sha=prior['independent_replay_sha256']
    else:
        lines=native(path,True);inspect(data,lines);replay=native(path,False);inspect(data,replay,False)
        main_lines=[l for l in lines if not l.startswith(('ROOT ','INS ','CALL ','COMPUTED ','END '))]
        replay_lines=[l for l in replay if not l.startswith(('ROOT ','INS ','CALL ','COMPUTED ','END '))]
        require(main_lines==replay_lines,'independent fresh-project replay differs');replay_sha=sha(('\n'.join(replay_lines)+'\n').encode())
        artifact.write_text('\n'.join(lines)+'\n')
    rows,functions=inspect(data,lines)
    old_path=ROOT/'data/re/m73_bosch_map_flow/result.json';old=json.loads(old_path.read_text());require(old['source_sha256']==SHA,'reused caller proof differs')
    reused={k:old['full_cfg_functions'][k] for k in ['0x24f88','0x21442','0x20002','0x81b28','0x856f8']}
    for f in reused.values():
        for r in f['instructions']:
            a=r['addr'];b=bytes.fromhex(r['bytes']);require(data[a:a+len(b)]==b,'reused caller listing differs')
    result=dict(software='I373DB04',source_sha256=SHA,artifact_sha256=sha(artifact.read_bytes()),
        independent_replay_sha256=replay_sha,byte_checked_rows=rows,
        controls=[l for l in lines if l.startswith(('RESULT ','PRIOR_CONTROLS '))],
        measured=[l for l in lines if l.startswith(('TIMER ','TIMER_PROOF ','COUNTER','CAC_','ENABLE_','DIVLU_','MAP_GATE ','PERIPHERAL_WAIT ','FLOW_DONE '))],
        full_cfg_functions=functions,reused_cfg_functions=reused,reused_source_sha256=sha(old_path.read_bytes()),
        local_guards={name:guard(data,a,n) for name,a,n in [
            ('counter',0x28408,0x2847c-0x28408),('first_factor',0x286d0,0x286f2-0x286d0),
            ('enable_prefix',0x22fb4,0x23042-0x22fb4),('latch',0x2857a,0x28594-0x2857a),
            ('CAC',0x1da36,0x1da4a-0x1da36),('invalid_read',0x414ec,0x41502-0x414ec)]},
        direct_reference_candidates={hex(a):direct_refs(data,a) for a in [0x8cf4,0x8cf8,0xa478,0xa47c,0x853c,0x85fc,0x8e80]},
        stock_words={hex(a):struct.unpack_from('<h',data,a)[0] for a in [0x72734,0x72736,0x72782,0x726be,0x7298c,0x7298e]},
        counts=dict(fresh_projects=2,MOV_controls_per_project=42,PRIOR_nonalias=18,PRIOR_alias=18,
            PRIOR_alias_mismatches=17,PRIOR_manual_bridge_checks=36,periodic_handler_invocations=100,
            cold_counter_prefix_invocations=3,CAC_leaf_invocations=1,enable_prefix_invocations=150,
            new_full_CFG_roots=len(functions),reused_full_CFG_roots=len(reused),
            enclosing_22FAE_instructions=len(functions['0x22fae']['instructions']),
            enclosing_22FAE_calls=len(functions['0x22fae']['calls']),
            tail_calls_after_enable=sum(int(l.split()[1],16)>=0x23042 for l in functions['0x22fae']['calls'])),
        first_numeric_unknown=dict(instruction=0x414f8,kind='DIVLU',divisor_field=0xf04fe,
            immediate_invalid_MDL_read=0x414fa,saved_unknown_field=0xf061e,V_guard_before_read=False),
        counter_reset_addresses=dict(F053C=[0x27110,0x81cd8],F05FC=[0x262aa,0x825ee]),
        working_F2374_tail_overwrites=[0x23860,0x23870,0x2387a],
        prefix_iterations_are_real_caller_cycles=False,signal_denominator_or_gate_RAM_patches=False,
        peripheral_completion_injected=False,completed_selected_2d_consumer=False,
        F0404_numeric_known=False,hardware_executed=False,
        manuals=['https://www.keil.com/dd/docs/datashts/infineon/c166ism.pdf',
                 'https://www.keil.com/dd/docs/datashts/st/st10_pm.pdf'])
    (OUT/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    (OUT/'PRIOR_backend_control.txt').write_text('\n'.join(l for l in lines if l.startswith(('RESULT ','PRIOR_CONTROL ','PRIOR_CONTROLS ')))+'\n')
    print('Gate sources: native periodic/counter/enable-prefix proofs pass; real upstream numeric DIVLU blocker and unchanged peripheral wait; no selected-consumer claim')
if __name__=='__main__':main()
