"""Read-only native probes for existing M73/M74K misfire and adsorber edits."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from opencalib import markup
from audit_st10_sets import CALL,READ,physical,u16

ROOT=Path(__file__).resolve().parents[1]
HEADLESS=Path('/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--headless',type=Path,default=HEADLESS)
    p.add_argument('--software',nargs='+',default=['I303CE05','I428RF09'])
    p.add_argument('--out',type=Path,default=ROOT/'data/re/st10_aux_sets')
    args=p.parse_args();args.out.mkdir(parents=True,exist_ok=True)
    for sw in args.software:
        path=ROOT/'images/stock_public_c166'/f'{sw}.bin';data=path.read_bytes();sha=hashlib.sha256(data).hexdigest();entry=markup.get(sw)
        mis=entry['functions']['misfire']['edits'];ads=entry['functions']['adsorber']['edits']
        if any(data[e['addr']]!=e['stock'] for e in mis+ads):raise ValueError('stock mismatch')
        def matches(pattern):return [m.start() for m in re.finditer(re.escape(pattern),data) if m.start()%2==0]
        def unique(pattern):
            found=matches(pattern)
            if len(found)!=1:raise ValueError('ambiguous signature '+pattern.hex())
            return found[0]
        low=mis[0]['addr'];page=low>>14
        refs={a:[] for a in (low,low+2)}
        for m in READ.finditer(data[:0x60000]):
            a=physical(m[1][0],u16(m[4]))
            if a in refs and m.start()%2==0:refs[a].append(m.start())
        if any(len(v)!=2 for v in refs.values()):raise ValueError('unexpected threshold consumers')
        window=min(refs[low+2])-8;extra=max(refs[low+2]);arithmetic=max(refs[low])-8
        joint=unique(bytes.fromhex('9af82fe09af82df0'))
        enable=unique(bytes.fromhex('d740')+page.to_bytes(2,'little')+bytes.fromhex('f3fcb7')+bytes([0x04 if page==0x18 else 0x34]))
        counter=u16(data,enable+52)
        # Counter address is the operand of MOV [counter],r14 in disable path.
        if data[enable+50:enable+52]!=bytes.fromhex('f68e'):raise ValueError('disable reset signature')
        counter2=u16(data,enable+56)
        select=unique(bytes.fromhex('d7403d00f3f23b00d740')+page.to_bytes(2,'little')+bytes.fromhex('43f2eb')+bytes([0 if page==0x18 else 0x30]))
        values=min(e['addr'] for e in ads if 0x61000<=e['addr']<0x74000)-8
        descs=[]
        for at in range(0,len(data)-16,2):
            if u16(data,at)==8 and u16(data,at+6)==8 and physical(u16(data,at+14),u16(data,at+12))==values:
                descs.append(at)
        if len(descs)!=1:raise ValueError('map descriptor ambiguous')
        descriptor=descs[0];calls=[]
        for m in CALL.finditer(data[:0x60000]):
            if m.start()%2==0 and physical(u16(m[2]),u16(m[1]))==descriptor:calls.append((m.start(),(m[4][0]<<16)|u16(m[5])))
        if len(calls)!=1:raise ValueError('map caller ambiguous')
        call,helper=calls[0]
        extra_switch=0 if page==0x18 else unique(bytes.fromhex('d7401d00f3fe9b3549e0eaf0'))
        params=[low,window,extra,arithmetic,joint,descriptor,helper,call,enable,counter,select,extra_switch,counter2,page,values]
        patches=[','.join(f"{e['addr']:x}:{e['off']:x}" for e in es) for es in (mis,ads)]
        with tempfile.TemporaryDirectory(prefix='opencalib-st10-aux-') as project:
            cmd=[str(args.headless),project,'audit','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(ROOT/'tools/ghidra'),'-postScript','VerifyImage.java',str(len(data)),sha,'-postScript','ProbeMoveFlags.java','-postScript','ProbeSt10AuxSets.java',*map(hex,params),*patches,'-postScript','ListAt.java',hex(window),'18',hex(joint),'32',hex(helper),'16',hex(call),'12',hex(enable),'24',hex(select),'20']
            result=subprocess.run(cmd,capture_output=True,text=True,timeout=300)
        output=result.stdout+result.stderr
        if result.returncode or 'ERROR' in output or not re.search(r'RESULT \d+ ST10 aux cases passed',output) or 'RESULT 42/42 move/PSW cases passed' not in output:
            raise RuntimeError(sw+': probe failed\n'+'\n'.join(s for s in output.splitlines() if 'ERROR' in s or 'Exception' in s or 'ProbeSt10AuxSets.java>' in s)[-6000:])
        observations=[s.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip() for s in output.splitlines() if '.java> ' in s]
        for s in observations:
            m=re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s',s)
            if m:
                at=int(m[1],16);raw=bytes.fromhex(m[2]);assert data[at:at+len(raw)]==raw
        cases=int(re.search(r'RESULT (\d+) ST10 aux cases passed',output)[1])+42
        report={'software':sw,'sha256':sha,'cases':cases,'addresses':dict(zip(['misfire_lower','misfire_window','misfire_second_upper','misfire_arithmetic','misfire_joint','adsorber_descriptor','map_helper','map_callsite','adsorber_enable','counter1','threshold_select','extra_switch','counter2','calibration_page','map_values'],params)),'observations':observations,'hardware_executed':False,'full_recipe_controller_executed':False,'runtime_input_reachability_verified':False,'inter_slice_pc_transfers_explicit':True}
        (args.out/f'{sw}.json').write_text(json.dumps(report,indent=2)+'\n');print(f'{sw}: {cases}/{cases} passed',flush=True)


if __name__=='__main__':main()
