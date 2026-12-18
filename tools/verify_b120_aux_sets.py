"""Bounded B120EQ16 adsorber/misfire recipe evidence; no hardware claims."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'data/re/b120_aux_sets'
GH='/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless'


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--inventory-only',action='store_true');args=parser.parse_args()
    OUT.mkdir(parents=True,exist_ok=True);path=ROOT/'images/stock_public_797/B120EQ16.bin';data=path.read_bytes();sha=hashlib.sha256(data).hexdigest()
    db=json.loads((ROOT/'data/markup.json').read_text())['B120EQ16']
    manifests=[]
    for key in ('adsorber','misfire'):
        edits=db['functions'][key]['edits']
        for edit in edits:assert data[edit['addr']]==edit['stock']
        manifest=OUT/(key+'_patches.txt');manifest.write_text(''.join(f"{e['addr']:x} {e['stock']:02x} {e['off']:02x}\n" for e in edits));manifests.append(str(manifest))
    assert data[0xb103f:0xb104c]==bytes.fromhex('061423324b696cffffffffff99')
    assert data[0x37c96:0x37cb6]==data[0xa437c:0xa439c]
    assert data[0x22590:0x225a4]==bytes.fromhex('f03edc4d992cf02cc021e004e005e00fdc4d496a')
    probe=[] if args.inventory_only else ['-postScript','ProbeMoveFlags.java','-postScript','ProbeBitMove.java','-postScript','ProbeB120AuxSets.java',*manifests]
    locations=[(0x3cf0c,106),(0x3d02c,180),(0x3dc62,24),(0xa6d9a,22),(0x37c96,20),(0x22590,80),(0x495dc,50),(0x498de,50)]
    listing=[v for address,count in locations for v in [hex(address),str(count)]]
    with tempfile.TemporaryDirectory(prefix='opencalib-b120-aux-') as project:
        command=[GH,project,'audit','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(ROOT/'tools/ghidra'),'-postScript','VerifyImage.java',str(len(data)),sha,*probe,'-postScript','ListAt.java',*listing]
        run=subprocess.run(command,capture_output=True,text=True,timeout=300)
    output=run.stdout+run.stderr
    if run.returncode or 'ERROR' in output or 'STOP:' in output:raise RuntimeError('\n'.join(line for line in output.splitlines() if any(word in line for word in ['ERROR','Exception','ProbeB120AuxSets.java>']))[-8000:])
    records=[line.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip() for line in output.splitlines() if '.java> ' in line]
    for r in records:
        m=re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s',r)
        if m:
            a=int(m[1],16);code=bytes.fromhex(m[2]);assert data[a:a+len(code)]==code
    if not args.inventory_only:
        if 'RESULT cases=' not in output or '42/42 move/PSW' not in output or '8/8 passed' not in output:raise RuntimeError(output[-10000:])
        old=json.loads((ROOT/'data/re/797_classzero/B120EQ16.json').read_text());assert old['sha256']==sha
        reply=json.loads((ROOT/'data/re/797_reply/B120EQ16.json').read_text());assert reply['sha256']==sha
        assert reply['code_table_base_under_startup_dpp']==0xbc2fc
        assert all(i in old['tested_indices'] for i in [35,36,37,38,39,46])
        counts=re.fullmatch(r'RESULT cases=(\d+) purge=(\d+) curve=(\d+) joint=(\d+) PASS',next(r for r in records if r.startswith('RESULT cases=')))
        classes={str(i):{'class':data[0xb99fe+i],'codes':[f'{int.from_bytes(data[0xbc2fc+8*i+2*j:0xbc2fe+8*i+2*j],"little"):04X}' for j in range(4)]} for i in [35,36,37,38,39,46]}
        (OUT/'B120EQ16.json').write_text(json.dumps({'sha256':sha,'native_cases':int(counts[1]),'case_counts':dict(zip(['adsorber_composed','misfire_curve','misfire_joint'],map(int,counts.groups()[1:]))),'observations':records,'class_fields':classes,
            'cache_evidence_reused':'data/re/797_classzero/B120EQ16.json','class46_shared_between':['adsorber','dk1'],
            'class46_reused_probe_includes_index':46 in old['tested_indices'],
            'hardware_executed':False,'whole_recipe_effect_verified':False,
            'misfire_curve':{'descriptor':'0xB103F','layout':'u8 count, inline u8 axis[count], inline u8 values[count]',
                'axis':'0xB1040','values':'0xB1046','count':6,'helper':'0x22590','input':'r14 low byte, native caller reads F8A0','descriptor_args':['r12=103F','r13=2C'],
                'byte_guard':'061423324b696cffffffffff99','helper_body_hex':data[0x22590:0x22604].hex(),'helper_body_sha256':hashlib.sha256(data[0x22590:0x22604]).hexdigest(),'callsites':['0x37CA2','0xA4388']}},indent=2)+'\n')
    (OUT/'B120EQ16_inventory.txt').write_text('\n'.join(records)+'\n');print('B120EQ16 '+('inventory passed' if args.inventory_only else '772 native aux cases passed'),flush=True)


if __name__=='__main__':main()
