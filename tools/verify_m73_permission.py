"""Execute M73 permission slices and conditional curve-to-output composition.

No full-controller runtime/hardware claim. Firmware and shipped markup unchanged.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from opencalib import markup

ROOT=Path(__file__).resolve().parents[1]
HEADLESS=Path('/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--headless',type=Path,default=HEADLESS)
    p.add_argument('--software',nargs='*',default=[f'{a}303{b}' for a in 'IA' for b in ('CD04','CE05','CF06')])
    p.add_argument('--out',type=Path,default=ROOT/'data/re/m73_permission')
    args=p.parse_args();args.out.mkdir(parents=True,exist_ok=True)
    for sw in args.software:
        path=ROOT/'images/stock_public_c166'/f'{sw}.bin';data=path.read_bytes();sha=hashlib.sha256(data).hexdigest()
        prior=json.loads((ROOT/'data/re/m73_consumers'/f'{sw}.json').read_text())
        if sha!=prior['sha256']:raise ValueError('image changed')
        timer=prior['consumers'][1]+24;fin=timer+248
        # Validate common native layout, while retaining per-version bit addresses.
        block=bytearray(data[timer:timer+54]);expected=bytearray.fromhex('9a5d03f08a0001700d059a5d06808a0001700d038a5e01200d059a5e07208a5d01c00d049a5d02b06f880d016e884a88f86c4af806c6')
        for pos in (0,10,20,26,30,36):
            block[pos+1]=expected[pos+1];block[pos+3]=expected[pos+3]
        if block!=expected or data[timer+154:timer+158]!=bytes.fromhex('4af806d3') or data[fin+70:fin+78]!=bytes.fromhex('4af802f14af80df2'):
            raise ValueError('unsupported permission layout')
        def unique(signature):
            positions=[i for i in range(0,len(data)-len(signature),2) if data[i:i+len(signature)]==signature]
            if len(positions)!=1:raise ValueError('ambiguous native slice')
            return positions[0]
        down1=unique(bytes.fromhex('8a0201100d059a0201000d026f880d016e884a88f8684af8378b'))
        down2=unique(bytes.fromhex('9a0206108a0b04908a0b02a06f880d016e884a88f8694af8179d'))
        rev=unique(bytes.fromhex('d7403d00f2fc6200d740180042fcca04fd011f37d7403d00f2fc6200d740180042fccc049d011e37'))
        fan=unique(bytes.fromhex('d7401800f3f27200f1642126f031f1269a880110e102f162d7401800f3f273002124f021f1249a880110e102'))
        edits=markup.get(sw)['functions']['dk1']['edits']
        if any(data[e['addr']]!=e['stock'] for e in edits):raise ValueError('stock mismatch')
        patch=','.join(f"{e['addr']:x}:{e['off']:x}" for e in edits)
        with tempfile.TemporaryDirectory(prefix='opencalib-m73-permission-') as project:
            cmd=[str(args.headless),project,'audit','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(ROOT/'tools/ghidra'),'-postScript','VerifyImage.java',str(len(data)),sha,'-postScript','ProbeMoveFlags.java','-postScript','ProbeM73Permission.java',*map(hex,(timer,prior['consumers'][0],prior['helper'],*prior['descriptors'],prior['counter'],prior['timer_flags'])),str(prior['timer_bit']),patch,hex(down1),hex(down2),hex(rev),hex(fan),'-postScript','ListAt.java',hex(timer),'16',hex(timer+130),'8',hex(timer+212),'10',hex(fin),'24',hex(down1),'9',hex(down2),'9',hex(rev),'14',hex(fan-16),'21',hex(fan+160),'10']
            result=subprocess.run(cmd,capture_output=True,text=True,timeout=300)
        output=result.stdout+result.stderr
        if result.returncode or 'ERROR' in output or 'RESULT 3420 slices + 1260 composed M73 permission cases passed' not in output or 'RESULT 42/42 move/PSW cases passed' not in output:
            raise RuntimeError(sw+': probe failed\n'+'\n'.join(s for s in output.splitlines() if 'ERROR' in s or 'Exception' in s or 'ProbeM73Permission.java>' in s)[-7000:])
        obs=[s.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip() for s in output.splitlines() if '.java> ' in s]
        for s in obs:
            m=re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s',s)
            if m:
                at=int(m[1],16);raw=bytes.fromhex(m[2]);assert data[at:at+len(raw)]==raw
        scalar_cases=int(re.search(r'SCALAR_CASES (\d+) passed',output)[1])
        report={'scalar_cases':scalar_cases,'scalar_entries':{'rev':rev,'fan':fan,'fan_correction':fan-16},'software':sw,'sha256':sha,'cases':4722+scalar_cases,'slices':3420,'composed':1260,'cpu':42,'downstream_entries':[down1,down2],'timer_entry':timer,'smooth_entry':timer+130,'other_gate_entry':timer+212,'final_entry':fin,'observations':obs,'full_recipe_rom_edits_loaded':True,'full_controller_executed':False,'runtime_input_reachability_verified':False,'hardware_executed':False,'inter_slice_pc_transfers_explicit':True}
        (args.out/f'{sw}.json').write_text(json.dumps(report,indent=2)+'\n');print(f'{sw}: {4722+scalar_cases}/{4722+scalar_cases} passed',flush=True)


if __name__=='__main__':main()
