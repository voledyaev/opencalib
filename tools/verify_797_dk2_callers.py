"""Own real DK2 callers and FD52/history-to-cache bridge, two exact images only."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'data/re/797_dk2_callers'
CALLS={'B120EQ16':{'index31':0x2fc1a,'index19':0x34190,'index15':0xa0cce,'index16a':0xa7576,'index16b':0xa75bc},'B122HR91':{'index31':0x316c6,'index19':0x348e8,'index15':0xa077e,'index16a':0xa7110,'index16b':0xa7156}}
def digest(b):return hashlib.sha256(b).hexdigest()
def measure(sw,mode,roots):
    profile=next(p for p in json.loads((ROOT/'data/re/797_dk2_groups/recipe_manifest.json').read_text())['profiles']if p['software']==sw);path=ROOT/'images/stock_public_797'/(sw+'.bin');data=path.read_bytes();assert digest(data)==profile['source_sha256']
    with tempfile.TemporaryDirectory(prefix='797-dk2-callers-')as tmp:
        scripts=Path(tmp)/'scripts';scripts.mkdir();(scripts/'Probe797Dk2Callers.java').write_bytes((ROOT/'tools/ghidra/Probe797Dk2Callers.java').read_bytes())
        cmd=['/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless',tmp,'proof','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(scripts),'-postScript','Probe797Dk2Callers.java',mode,*[v for role,at in roots.items()for v in (role,hex(at))]]
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=180)
    output=result.stdout+result.stderr;lines=[l.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip()for l in output.splitlines()if '.java> 'in l]
    artifact=dict(software=sw,source_sha256=digest(data),observations=lines,functions={},code={},calls=[],errors=[l for l in output.splitlines()if'ERROR'in l or'Exception'in l])
    for line in lines:
        if line.startswith('CODE '):
            _,role,at,raw,*text=line.split();a=int(at,16);b=bytes.fromhex(raw);assert data[a:a+len(b)]==b;artifact['code'].setdefault(role,[]).append(dict(address=a,raw=raw,text=' '.join(text)))
        elif line.startswith('FUNCTION '):
            _,role,start,end,n,returns=line.split();a,z=int(start,16),int(end,16);artifact['functions'][role]=dict(start=a,end_exclusive=z,instructions=int(n),returns=int(returns),sha256=digest(data[a:z]))
        elif line.startswith('FUNCTION_CALL '):
            _,role,at,target=line.split();artifact['calls'].append(dict(role=role,address=int(at,16),target=int(target,16)))
    (OUT/(sw+'_'+mode+'.json')).write_text(json.dumps(artifact,indent=2)+'\n')
    if artifact['errors']:raise RuntimeError('\n'.join(artifact['errors'])[-4000:])
    print(sw,mode,[(role,hex(f['start']),f['instructions'])for role,f in artifact['functions'].items()if not role.startswith('callee')],flush=True)

ROOTS={'B120EQ16':{'index31':0x2f80e,'index19':0x33e86,'index15':0xa0980,'index16':0xa753e},'B122HR91':{'index31':0x312ba,'index19':0x345de,'index15':0xa0430,'index16':0xa70d8}}

def native_config(sw):
    recipe=next(p for p in json.loads((ROOT/'data/re/797_dk2_groups/recipe_manifest.json').read_text())['profiles']if p['software']==sw)
    cached=json.loads((ROOT/'data/re/797_dk2_cache'/(sw+'_cfg.json')).read_text());dispatch=json.loads((OUT/(sw+'_closure.json')).read_text());d=recipe['decoded'];b=recipe['blocks'];own=sw=='B122HR91'
    data=(ROOT/'images/stock_public_797'/(sw+'.bin')).read_bytes();assert digest(data)==recipe['source_sha256']
    reloc=json.loads((ROOT/'data/re/797_dk2_cache/relocation_manifest.json').read_text())
    mapping={int(k,16):(int(v,16)if own else int(k,16))for k,v in reloc['data'].items()}
    D=lambda v:mapping.get(v,v)
    word=lambda at:int.from_bytes(data[at:at+2],'little')
    class_descriptor=D(0xb55d4)+14*3;source_index=data[class_descriptor+1];logical=word(D(0xbc600)+2*source_index);assert 0x8000<=logical<0xc000
    physical=lambda p:0xf0000+(p&0x3fff)
    cfg=dict(app_start=b['selector']['entry'],app_end=b['selector']['end_exclusive'],history_start=b['history']['entry'],history_end=b['history']['end_exclusive']+82,
             dispatcher=dispatch['functions']['dispatcher']['start'],activation=cached['functions']['activation']['start'],
             reply=cached['functions']['reply']['start'],reply_end=cached['functions']['reply']['end_exclusive'],serializer=cached['functions']['serializer']['start'],serializer_end=cached['functions']['serializer']['end_exclusive'],
             class_base=recipe['class_table_base'],class_source=physical(logical),source_select=D(0xb9afa),lock_bit=11 if own else 10,
             history=d['history'],scan_count=d['history']+1,flag_word=d['flag_word'],flag0=d['flag0'],flag1=d['flag1'],app_state=physical(d['state']),gate5_state=physical(d['gate5_state']),extra_state=physical(d['extra_gate_state'])if d['extra_gate_state']else 0,gate_word=physical(d['gate']),thermal=d['thermal'],selector_ROM=d['selector'],thermal_threshold=d['thermal_threshold'],app_counter=physical(d['counter']),counter_threshold=d['counter_threshold'],state33=0xf3046)
    assert data[D(0xb9afa)]==1 and data[recipe['class_table_base']+33]==3
    assert all(e['addr']!=recipe['class_table_base']+33 for e in recipe['recipe'])
    assert [word(D(0xbc2fc)+8*33+2*i)for i in range(4)]==[0x480]*4
    return recipe,cfg,mapping

def run_native(sw):
    recipe,cfg,mapping=native_config(sw);path=ROOT/'images/stock_public_797'/(sw+'.bin')
    encoded=','.join(f'{k}:{v:x}'for k,v in cfg.items());data_encoded=','.join(f'{k:x}:{v:x}'for k,v in mapping.items())
    patches=[','.join(f"{e['addr']:x}:{e['off']:x}"for e in edits)for edits in (recipe['class_edits'],recipe['recipe'])]
    with tempfile.TemporaryDirectory(prefix='797-dk2-real-callers-')as tmp:
        scripts=Path(tmp)/'scripts';scripts.mkdir();(scripts/'Probe797Dk2Callers.java').write_bytes((ROOT/'tools/ghidra/Probe797Dk2Callers.java').read_bytes())
        cmd=['/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless',tmp,'proof','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(scripts),'-postScript','Probe797Dk2Callers.java','native',sw,encoded,*patches,recipe['source_sha256'],data_encoded]
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=240)
    output=result.stdout+result.stderr;lines=[l.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip()for l in output.splitlines()if '.java> 'in l];errors=[l for l in output.splitlines()if'ERROR'in l or'Exception'in l or'error:'in l]
    byte_checks=0;data=path.read_bytes()
    for line in lines:
        if line.startswith('CODE '):
            _,role,address,raw,*text=line.split();at=int(address,16);raw=bytes.fromhex(raw);assert data[at:at+len(raw)]==raw;byte_checks+=1
    artifact=dict(software=sw,source_sha256=digest(data),config=cfg,observations=lines,errors=errors,byte_checked_instructions=byte_checks,class33_untouched_by_recipe=True,report_words33=[0x480]*4,hardware_executed=False)
    (OUT/(sw+'_native.json')).write_text(json.dumps(artifact,indent=2)+'\n')
    if errors or not any(l.startswith('RESULT scenarios=87 visits=870 ')for l in lines):raise RuntimeError(sw+'\n'+'\n'.join(errors+lines[-8:])[-5000:])
    print(sw+':87 connected cases/870 native visits passed',flush=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--measure-callers',action='store_true');parser.add_argument('--native',action='store_true');args=parser.parse_args();OUT.mkdir(parents=True,exist_ok=True)
    if args.measure_callers:
        for sw in ROOTS:measure(sw,'local',ROOTS[sw])
    if args.native:
        for sw in ROOTS:run_native(sw)

if __name__=='__main__':main()
