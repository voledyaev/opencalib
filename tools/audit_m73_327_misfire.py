"""Targeted I327RC07 threshold consumers; no proposed product recipe."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from audit_st10_sets import READ, physical, u16
ROOT=Path(__file__).resolve().parents[1]


def main():
    sw='I327RC07'
    path=ROOT/f'images/stock_public_c166/{sw}.bin'
    data=path.read_bytes()
    ref=(ROOT/'images/stock_public_c166/I303CE05.bin').read_bytes()
    slices=[('window',0x2c41c,0x2e01e,56),('second_upper',0x5006a,0x46802,20),('arithmetic',0x51112,0x478b2,36)]
    comparisons=[]
    for name,at,old,n in slices:
        assert data[at:at+n]==ref[old:old+n], name
        comparisons.append({'name':name,'address':at,'reference_address':old,'length':n,'sha256':hashlib.sha256(data[at:at+n]).hexdigest(),'exact_match':True})
    refs={hex(a):[] for a in (0x601e4,0x601e6,0x6066a)}
    for m in READ.finditer(data[:0x60000]):
        a=physical(m[1][0],u16(m[4]))
        if hex(a) in refs and m.start()%2==0:
            refs[hex(a)].append({'address':m.start(),'bytes':m[0].hex()})
    sha=hashlib.sha256(data).hexdigest()
    with tempfile.TemporaryDirectory(prefix='m73-327-misfire-') as work:
        cmd=['/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless',work,'audit','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(ROOT/'tools/ghidra')+';'+str(ROOT/'data/re/m73_327'),'-postScript','VerifyImage.java',str(len(data)),sha,'-postScript','ProbeMoveFlags.java','-postScript','Probe327Misfire.java','-postScript','ListAt.java','0x2c41c','18','0x5006a','6','0x51112','14','0x2c546','80']
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=300)
    output=result.stdout+result.stderr
    if result.returncode or 'ERROR' in output or 'RESULT 220 I327RC07' not in output or 'RESULT 42/42 move/PSW cases passed' not in output:
        raise RuntimeError(output[-14000:])
    obs=[s.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip() for s in output.splitlines() if '.java> ' in s]
    for line in obs:
        m=re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s',line)
        if m:
            at=int(m[1],16);raw=bytes.fromhex(m[2]);assert data[at:at+len(raw)]==raw
    report={'software':sw,'sha256':sha,'slices':comparisons,'joint':{'entry':0x2c546,'end':0x2c626,'counter':0xa14a,'reason':0xf48e4,'inhibit_word':0xfd8e,'inhibit_bit':5,'sha256':hashlib.sha256(data[0x2c546:0x2c626]).hexdigest()},'explicit_extp_reference_candidates':refs,'thresholds':{'lower':{'address':0x601e4,'u16':u16(data,0x601e4)},'upper':{'address':0x601e6,'u16':u16(data,0x601e6)},'alternate_upper':{'address':0x6066a,'u16':u16(data,0x6066a)}},'native_cases':220,'window_joint_composed_cases':44,'composition_pc_bridge_explicit':True,'intervening_code_executed':False,'cpu_control_cases':42,'observations':obs,'product_recipe_proposed':False,'runtime_input_reachability_verified':False,'hardware_executed':False}
    (ROOT/'data/re/m73_327/I327RC07_misfire.json').write_text(json.dumps(report,indent=2)+'\n')
    print('I327RC07: 220 native stock/control consumer cases + 42 CPU controls passed')


if __name__=='__main__':main()
