"""B120 DK1 application calibration audit and native contrasts, full ROM recipe.

No diagnostic cache rerun, no physical lambda/engine claim.
"""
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


def structure(data,edits):
    groups=[('diagnostic_classes',0xb99fe,0xb9afe),('map_u8_12x16',0xb1bfe,0xb1cbe),('curve_u8_10',0xb1aed,0xb1af7),('curve_u8_8_a',0xb0b5c,0xb0b64),('curve_u8_8_b',0xb0b6d,0xb0b75),('configuration',0xb834d,0xb834f),('configuration_mask',0xb8365,0xb8366),('threshold',0xb9845,0xb9846),('application_scalar',0xb0b76,0xb0b77),('application_hysteresis',0xb0b7a,0xb0b7c)]
    out=[];covered=[]
    for name,lo,hi in groups:
        rows=[e for e in edits if lo<=e['addr']<hi]
        covered.extend(e['addr'] for e in rows)
        out.append({'kind':name,'start':lo,'end_exclusive':hi,'edit_records':len(rows),'changed_bytes':sum(e['stock']!=e['off'] for e in rows),'unchanged_records':sum(e['stock']==e['off'] for e in rows),'indices':[e['addr']-0xb99fe for e in rows] if name=='diagnostic_classes' else None})
    if sorted(covered)!=sorted(e['addr'] for e in edits) or len(set(covered))!=117:raise ValueError('unclassified/duplicate edits')
    patched=bytearray(data)
    for e in edits:patched[e['addr']]=e['off']
    if set(patched[0xb1bfe:0xb1cbe])!={128}:raise ValueError('map is not uniformly 128')
    layouts=[{'kind':'2D_u8_values_u8_axes','values':0xb1bfe,'rows':12,'columns':16,'row_stride':16,'row_count_address':0xb00c8,'row_axis':0xb00c9,'column_count_address':0xb0090,'column_axis':0xb0091,'row_axis_values':list(data[0xb00c9:0xb00d5]),'column_axis_values':list(data[0xb0091:0xb00a1]),'axis_helper':0x221f6,'lookup_helper':0x2351c,'axis_writer':0x278da,'consumer':0x3bfe0,'ram_output':0xf42fe,'downstream_output':0xf42fc,'recipe_data_constant':128,'purpose':'unknown','physical_units_verified':False}]
    for header,n in [(0xb0b53,8),(0xb0b64,8),(0xb1ae2,10)]:
        if data[header]!=n:raise ValueError('compact curve count changed')
        layouts.append({'kind':'1D_u8_axis_u8_values','header':header,'count':n,'axis':header+1,'values':header+1+n,'axis_values':list(data[header+1:header+1+n]),'lookup_helper':0x22590,'recipe_data_constant':0,'purpose':'unknown','physical_units_verified':False})
    return {'records':117,'changed_bytes':sum(e['stock']!=e['off'] for e in edits),'noops':sum(e['stock']==e['off'] for e in edits),'classes':7,'application_records':110,'groups':out,'measured_layouts':layouts}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--headless',type=Path,default=HEADLESS);p.add_argument('--out',type=Path,default=ROOT/'data/re/b120_dk1_effect');args=p.parse_args();args.out.mkdir(parents=True,exist_ok=True)
    sw='B120EQ16';path=ROOT/'images/stock_public_797'/f'{sw}.bin';data=path.read_bytes();sha=hashlib.sha256(data).hexdigest();assert (len(data),sha)==IMAGES[sw][:2]
    edits=markup.get(sw)['functions']['dk1']['edits'];assert len(edits)==117 and all(data[e['addr']]==e['stock'] for e in edits)
    params=checksum.find_params(data);assert checksum.verify(data,params)
    inventory=structure(data,edits);patch=','.join(f"{e['addr']:x}:{e['off']:x}" for e in edits)
    # Refuse a different typed access form, even if the source values match.
    for address,signature in [(0x221f6,'f03edc4d998cf01cf02c7c8f001f'),(0x2351c,'d4a00000d4b00200dc4fa94ec04e'),(0x22590,'f03edc4d992cf02cc021e004e005e00f'),(0x3c00a,'c0845c54d7403d00f6f4fe02')]:
        raw=bytes.fromhex(signature);assert data[address:address+len(raw)]==raw
    listings=[(0x258,4),(0x278da,16),(0x3bfe0,15),(0x2351c,16),(0x3c18a,15),(0x3516c,5),(0x353c6,16),(0x39ac2,24),(0x351e0,8),(0x35268,28),(0x96018,32),(0x961e8,8),(0x96232,8),(0x2fc2c,31)]
    with tempfile.TemporaryDirectory(prefix='opencalib-b120-dk1-effect-') as project:
        cmd=[str(args.headless),project,'audit','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(ROOT/'tools/ghidra'),'-postScript','VerifyImage.java',str(len(data)),sha,'-postScript','ProbeMoveFlags.java','-postScript','ProbeB120Dk1Effect.java',patch,'-postScript','ListAt.java',*[a for pair in listings for a in (hex(pair[0]),str(pair[1]))]]
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=300)
    output=result.stdout+result.stderr
    if result.returncode or 'ERROR' in output or 'RESULT 1016 B120 DK1 application cases passed' not in output or 'RESULT 42/42 move/PSW cases passed' not in output:
        raise RuntimeError('B120 probe failed\n'+'\n'.join(s for s in output.splitlines() if 'ERROR' in s or 'Exception' in s or 'ProbeB120Dk1Effect.java>' in s)[-7000:])
    obs=[s.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip() for s in output.splitlines() if '.java> ' in s]
    for s in obs:
        m=re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s',s)
        if m:
            at=int(m[1],16);raw=bytes.fromhex(m[2]);assert data[at:at+len(raw)]==raw
    report={'software':sw,'sha256':sha,'cases':1058,'native_cases':1016,'cpu_cases':42,'inventory':inventory,'observations':obs,'full_117_rom_recipe_loaded':True,'startup_dpp_stores_executed':True,'runtime_dpp_context_verified':False,'unknown_source_inputs':['F8A0','F85D','F031D','F0321','F0292','F42FA','entry r9','FD36.13'],'hardware_executed':False,'full_closed_loop_controller_executed':False,'inter_function_pc_bridges_explicit':True,'checksum_recomputed_in_probe':False}
    (args.out/f'{sw}.json').write_text(json.dumps(report,indent=2)+'\n');(args.out/'layouts.json').write_text(json.dumps({'software':sw,'sha256':sha,'structures':inventory['measured_layouts']},indent=2)+'\n');print('B120EQ16: 1058/1058 passed',flush=True)


if __name__=='__main__':main()
