"""B120 DK2 application effects with stock/classes-only/full22 ROM contrasts."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from opencalib import markup,checksum
from verify_797_initial import IMAGES

ROOT=Path(__file__).resolve().parents[1]
HEADLESS=Path('/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless')


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--headless',type=Path,default=HEADLESS);p.add_argument('--out',type=Path,default=ROOT/'data/re/b120_dk2_effect');args=p.parse_args();args.out.mkdir(parents=True,exist_ok=True)
    sw='B120EQ16';data=(ROOT/'images/stock_public_797'/f'{sw}.bin').read_bytes();sha=hashlib.sha256(data).hexdigest();assert (len(data),sha)==IMAGES[sw][:2]
    entry=markup.get(sw);edits=entry['functions']['dk2']['edits'];assert len(edits)==22 and all(data[e['addr']]==e['stock'] for e in edits);assert checksum.verify(data,checksum.find_params(data))
    classes=[e for e in edits if 0xb99fe<=e['addr']<0xb9afe];application=[e for e in edits if e not in classes];assert len(classes)==4 and len(application)==18
    assert {e['addr'] for e in application}=={0xb1d3d,0xb1d40,*range(0xb0bcf,0xb0bdf)}
    cross=[]
    for name,fn in entry['functions'].items():
        if name=='dk2':continue
        other={e['addr']:e for e in fn['edits']}
        for e in edits:
            if e['addr'] in other:cross.append({'function':name,'address':e['addr'],'dk2_off':e['off'],'other_off':other[e['addr']]['off']})
    assert data[0xb83ef]==8 and data[0xb1d38]&1==0
    for at,signature in [(0x21e06,'e004f03d992cc021f02c496a'),(0x2291a,'f03ec07200c2dc4d998cc0845c8e7c1e'),(0xa23be,'e6fcd70be6fd2c00f2feb289da021a29'),(0x3c8b2,'d7402c00c2f4381d68412d20')]:
        raw=bytes.fromhex(signature);assert data[at:at+len(raw)]==raw
    patches=[','.join(f"{e['addr']:x}:{e['off']:x}" for e in subset) for subset in (classes,edits)]
    listings=[(0x2783e,4),(0x21e06,29),(0x2291a,17),(0xa23be,17),(0x3c8b2,18),(0x3c8fe,12),(0x3c934,21),(0x4148c,9)]
    path=ROOT/'images/stock_public_797'/f'{sw}.bin'
    with tempfile.TemporaryDirectory(prefix='opencalib-b120-dk2-effect-') as project:
        cmd=[str(args.headless),project,'audit','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(ROOT/'tools/ghidra'),'-postScript','VerifyImage.java',str(len(data)),sha,'-postScript','ProbeMoveFlags.java','-postScript','ProbeB120Dk2Effect.java',*patches,'-postScript','ListAt.java',*[v for pair in listings for v in (hex(pair[0]),str(pair[1]))]]
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=240)
    output=result.stdout+result.stderr
    if result.returncode or 'ERROR' in output or 'RESULT 714 B120 DK2 application cases passed' not in output or 'RESULT 42/42 move/PSW cases passed' not in output:
        raise RuntimeError('B120 DK2 probe failed\n'+'\n'.join(s for s in output.splitlines() if 'ERROR' in s or 'Exception' in s or 'ProbeB120Dk2Effect.java>' in s)[-7000:])
    obs=[s.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip() for s in output.splitlines() if '.java> ' in s]
    for s in obs:
        m=re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s',s)
        if m:
            at=int(m[1],16);raw=bytes.fromhex(m[2]);assert data[at:at+len(raw)]==raw
    layouts=[{'kind':'u8_axis_external_q8_index','header':0xb83ef,'axis':0xb83f0,'count':8,'axis_values':list(data[0xb83f0:0xb83f8]),'direct_dpp_context':{'dpp0':0x2e},'helper':0x21e06,'writer':0x2783e,'source':'F8A0','normalized_ram':0xf09b2,'purpose':'unknown'}]
    for name,at,value in [('upper_window',0xb0bcf,255),('lower_window',0xb0bd7,0)]:
        layouts.append({'kind':'1D_u8_values_external_q8_index','values':at,'count':8,'data_header':None,'axis_header':0xb83ef,'helper':0x2291a,'recipe_constant':value,'consumer':0xa23be,'ram_bit':'F020B.5','purpose':'unknown'})
    report={'software':sw,'sha256':sha,'cases':756,'native_cases':714,'cpu_cases':42,'variants':['stock','classes_only','full22_recipe'],'class_edit_count':4,'class_indices':[e['addr']-0xb99fe for e in classes],'application_edits':application,'same_address_cross_recipe_fields':cross,'factory_selector':{'address':0xb1d38,'value':data[0xb1d38],'changed_by_recipe':False,'thermal_branch_selected':False},'layouts':layouts,'reused_evidence':['data/re/797_consumers/B120EQ16.json: isolated B1D3D threshold and sticky FD52.0','data/re/797_flags/B120EQ16.json: FD52.0 to OR-history F40EB','data/re/797_mask/: class consumer and cache evidence; not reexecuted'],'observations':obs,'startup_dpp_stores_executed':True,'runtime_dpp_context_verified':False,'hardware_executed':False,'full_ecu_controller_executed':False,'direct_thermal_entry_is_control':True,'unknown_sources':['F8A0','F85D','F02D8 bits5/7','logical B078 bit0 -> startup F3078','F402B'],'separate_window_and_selector_bits_not_assumed_connected':True,'checksum_recomputed_in_probe':False}
    (args.out/f'{sw}.json').write_text(json.dumps(report,indent=2)+'\n');(args.out/'layouts.json').write_text(json.dumps({'software':sw,'sha256':sha,'structures':layouts},indent=2)+'\n');print('B120EQ16: 756/756 passed',flush=True)


if __name__=='__main__':main()
