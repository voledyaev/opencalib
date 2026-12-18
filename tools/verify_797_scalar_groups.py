"""Offline own scalar slots/read consumers; no physical label inference."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

from opencalib import markup

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'data/re/797_scalar_groups'
BLOCKS={'hysteresis0':(0x3c884,46,[2,10,20,26,34,44]),
        'hysteresis1':(0x3c9d0,44,[2,10,18,24,32,42]),
        'counter':(0x9d282,48,[2,6,12,16,24,32,38,46]),
        'selected':(0x9d2f2,58,[2,10,14,20,24,28,32,36,40,44,48,50,54,56])}
def sha(b):return hashlib.sha256(b).hexdigest()
def u16(b,p):return int.from_bytes(b[p:p+2],'little')
def pattern(b,offsets):
    return re.compile(b''.join(b'.'if any(a<=i<a+2 for a in offsets)else re.escape(bytes([v]))for i,v in enumerate(b)),re.S)

# Only presentation fields are localized. Keep proof data and editor labels independent.
SCALAR_TEXT = json.loads(Path(__file__).with_name('report_text.json').read_text(encoding='utf-8'))['scalar']


def report_scalar(param):
    result = param.copy()
    for key in ('title', 'unit', 'note'):
        text = result.get(key)
        if text:
            for source, target in SCALAR_TEXT.items():
                text = text.replace(source, target)
            result[key] = text
    if 'slot_labels' in result:
        result['slot_labels'] = [SCALAR_TEXT.get(label, label) for label in result['slot_labels']]
    return result


def inventory():
    ref=(ROOT/'images/stock_public_797/B120EQ16.bin').read_bytes()
    templates={k:pattern(ref[a:a+n],v)for k,(a,n,v)in BLOCKS.items()}
    rows=[]
    for profile in json.loads((ROOT/'data/re/797_groups/guardmanifest_all.json').read_text())['profiles']:
        sw=profile['software'];data=(ROOT/'images/stock_public_797'/(sw+'.bin')).read_bytes();assert sha(data)==profile['source_sha256']
        params=markup.get(sw)['params'];fuel=params['Ind_FuelOff'];vent=params['Ind_Vent']
        fuel_slots=sorted(fuel['addr']);assert len(fuel_slots)==4 and fuel_slots[1]==fuel_slots[0]+1 and fuel_slots[3]==fuel_slots[2]+1
        fuel_words=[fuel_slots[0],fuel_slots[2]]
        assert [min(fuel['addr'][:2]),min(fuel['addr'][2:])]==fuel_words, (sw,'source slot order differs')
        fan_slots=vent['addr'];assert len(fan_slots)==4
        blocks={};problems=[]
        for role,template in templates.items():
            hits=list(template.finditer(data[:0xb0000]));matching=[]
            for m in hits:
                b=m.group()
                if role.startswith('hysteresis'):
                    channel=int(role[-1]);on,off=(u16(b,10)+0xb0000,u16(b,34 if channel==0 else 32)+0xb0000)
                    if [off,on]==fan_slots[channel*2:channel*2+2]:matching.append(m)
                elif role=='counter':
                    if u16(b,6)+0xb8000==fuel_words[1]:matching.append(m)
                elif role=='selected':
                    if [u16(b,20)+0xb8000,u16(b,10)+0xb8000]==fuel_words:matching.append(m)
            if len(matching)!=1:
                problems.append(dict(role=role,typed_hits=len(hits),own_slot_matches=len(matching)));continue
            m=matching[0];b=m.group();entry=m.start();decoded={}
            if role.startswith('hysteresis'):
                channel=int(role[-1]);si=24 if channel==1 else 26;di=18 if channel==1 else 20;last=42 if channel==1 else 44
                assert u16(b,2)==u16(b,si) and u16(b,di)==u16(b,last)
                decoded=dict(source_logical=u16(b,2),output_logical=u16(b,di),output_bit=7 if channel==0 else 0,on=fan_slots[channel*2+1],off=fan_slots[channel*2])
            elif role=='counter':
                assert u16(b,12)==u16(b,24)==u16(b,38) and u16(b,32)==u16(b,46)
                decoded=dict(source_logical=u16(b,2),threshold=u16(b,6)+0xb8000,limit=u16(b,16)+0xb8000,counter_logical=u16(b,12),flags_logical=u16(b,32))
            else:
                assert u16(b,14)==u16(b,24)==u16(b,28)
                assert b[44]&15==b[50]&15==15 and b[56]&15==14 and b[44]>>4==b[56]>>4 and b[45]==b[51]==b[57] and b[45]<0x80
                helper=(b[35]<<16)|u16(b,36);helper_body=data[helper:helper+14]
                assert helper_body==ref[0x20fdc:0x20fea]
                decoded=dict(mode_logical=u16(b,2),mode0=fuel_words[0],mode1=fuel_words[1],output_logical=u16(b,14),addend=u16(b,32)+0xb8000,helper=helper,helper_end=helper+14,helper_sha256=sha(helper_body),flag_word=0xfd00+2*b[45],request_bit=b[44]>>4,also_set_bit=b[50]>>4,source_logical=u16(b,40),reset_logical=u16(b,48),above_target=(entry&0xf0000)|u16(b,54))
            blocks[role]=dict(entry=entry,end_exclusive=m.end(),sha256=sha(b),decoded=decoded)
        if not problems:
            assert blocks['counter']['decoded']['source_logical']==blocks['selected']['decoded']['source_logical']
            assert blocks['counter']['decoded']['flags_logical']==blocks['selected']['decoded']['mode_logical']
            assert blocks['hysteresis0']['decoded']['source_logical']==blocks['hysteresis1']['decoded']['source_logical']
        rows.append(dict(software=sw,source_sha256=sha(data),source_markup=dict(fuel=report_scalar(fuel),vent=report_scalar(vent)),fuel_words=fuel_words,fuel_values=[u16(data,p)for p in fuel_words],vent_slots=fan_slots,vent_values=[data[p]for p in fan_slots],blocks=blocks,problems=problems,code_guard=dict(start=0,end_exclusive=0xb0000,sha256=sha(data[:0xb0000])),stock_checksum_status=profile['stock_checksum_status']))
    return rows

def native_parameters(row):
    b=row['blocks'];h0=b['hysteresis0'];h1=b['hysteresis1'];c=b['counter'];sel=b['selected'];hd=h0['decoded'];hd1=h1['decoded'];cd=c['decoded'];sd=sel['decoded']
    return [h0['entry'],h1['entry'],c['entry'],sel['entry'],sd['helper'],sd['mode0'],sd['mode1'],cd['limit'],sd['addend'],sd['source_logical'],hd['source_logical'],hd['output_logical'],hd1['output_logical'],cd['counter_logical'],sd['mode_logical'],sd['output_logical'],sd['reset_logical'],sd['flag_word'],sd['request_bit'],sd['also_set_bit'],sd['above_target'],hd['off'],hd['on'],hd1['off'],hd1['on']]

def run_native(row):
    sw=row['software'];data=(ROOT/'images/stock_public_797'/(sw+'.bin')).read_bytes();parameters=native_parameters(row)
    with tempfile.TemporaryDirectory(prefix='797-scalar-groups-')as tmp:
        scripts=Path(tmp)/'scripts';scripts.mkdir();(scripts/'Probe797ScalarGroups.java').write_bytes((ROOT/'tools/ghidra/Probe797ScalarGroups.java').read_bytes())
        cmd=['/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless',tmp,'proof','-import',str(ROOT/'images/stock_public_797'/(sw+'.bin')),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(scripts),'-postScript','Probe797ScalarGroups.java',*[hex(p)for p in parameters]]
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=180)
    output=result.stdout+result.stderr
    lines=[line.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip()for line in output.splitlines()if '.java> 'in line]
    results=[re.fullmatch(r'RESULT cases=(\d+) fan=(\d+) counter=(\d+) selected=(\d+) aliases=(\d+) PASS',line)for line in lines];result=next((m for m in results if m),None)
    if result is None or 'ERROR'in output:
        raise RuntimeError(sw+'\n'+'\n'.join(line for line in output.splitlines()if any(key in line for key in ['ERROR','Exception','RESULT','Probe797ScalarGroups.java:']))[-4000:])
    measured={};covered={}
    for line in lines:
        if line.startswith('CODE '):
            _,role,address,raw,*text=line.split();a=int(address,16);code=bytes.fromhex(raw);assert data[a:a+len(code)]==code;covered.setdefault(role,set()).update(range(a,a+len(code)))
        elif line.startswith('SLICE '):
            _,role,start,end,n,returns=line.split();a,z=int(start,16),int(end,16);assert covered[role]==set(range(a,z));measured[role]=dict(start=a,end_exclusive=z,instructions=int(n),returns=int(returns),sha256=sha(data[a:z]))
    assert set(measured)==set(BLOCKS)|{'helper'}
    for role in BLOCKS:assert measured[role]['sha256']==row['blocks'][role]['sha256']
    assert measured['helper']['sha256']==row['blocks']['selected']['decoded']['helper_sha256']
    evidence=dict(software=sw,source_sha256=sha(data),invocation_parameters=parameters,case_counts=dict(zip(('total','hysteresis','counter','selected','aliases'),map(int,result.groups()))),measured=measured,observations=lines,hardware_verified=False,enclosing_caller_executed=False,runtime_DPP_context_verified=False)
    (OUT/(sw+'_native.json')).write_text(json.dumps(evidence,indent=2)+'\n');print(sw+': '+result[0],flush=True)

def write_manifest(rows,groups):
    profiles=[]
    for group in groups:
        sw=group['representative'];path=OUT/(sw+'_native.json')
        if not path.exists():return
        evidence=json.loads(path.read_text());rep=next(r for r in rows if r['software']==sw)
        assert evidence['source_sha256']==rep['source_sha256'] and evidence['invocation_parameters']==native_parameters(rep)
        for sw in group['members']:
            row=next(r for r in rows if r['software']==sw);fuel=row['fuel_words'];vent=row['vent_slots'];blocks=row['blocks']
            assert native_parameters(row)==native_parameters(rep)
            assert all(blocks[role]['sha256']==rep['blocks'][role]['sha256']for role in BLOCKS)
            roles=[dict(slot=i,address=a,width='u16le',role='mode'+str(i),raw=row['fuel_values'][i])for i,a in enumerate(fuel)]
            fanroles=[dict(slot=i,address=a,width='u8',role=('off'if i%2==0 else'on')+str(i//2+1),raw=row['vent_values'][i])for i,a in enumerate(vent)]
            ordered=all(row['vent_values'][i]<=row['vent_values'][i+1]for i in (0,2))
            profiles.append(dict(row,native_representative=group['representative'],native_evidence=group['representative']+'_native.json',full_consumer_slice_bytes_equal_native_representative=True,source_fuel_byte_order=row['source_markup']['fuel']['addr'],source_vent_slot_order=row['source_markup']['vent']['addr'],fuel_slot_roles=roles,vent_slot_roles=fanroles,stock_hysteresis_ordered=ordered,recommended_fuel=dict(format='raw_u16le',slot_labels=['mode 0','mode 1'],ordered_pairs=[],physical_units_verified=False),recommended_vent=dict(format='raw_u8',slot_labels=['clear flag 1','set flag 1','clear flag 2','set flag 2'],ordered_pairs=[[0,1],[2,3]],physical_units_verified=False),DPP_conditions=dict(hysteresis='explicit EXTP2C; tested DPP0=0/2E/3FF and DPP2=3C/3D',fuel='calibration requires DPP0=2E; tested DPP2=3C/3D and DPP3=3; alternate DPP0 controls read alternate physical bytes'),purpose='unknown',hardware_verified=False))
    assert len(profiles)==42
    (OUT/'scalar_manifest.json').write_text(json.dumps(dict(profiles=profiles,groups=groups,native_case_count=sum(json.loads((OUT/(g['representative']+'_native.json')).read_text())['case_counts']['total']for g in groups),physical_units_verified=False),ensure_ascii=False,indent=2)+'\n')

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--native',action='store_true');args=parser.parse_args()
    OUT.mkdir(exist_ok=True,parents=True);rows=inventory();groups={}
    for row in rows:
        if row['problems']:continue
        # Decode/bind addresses remain explicit; all differing logical inputs and
        # outputs, calibration pointers and code entries form separate groups.
        key=json.dumps({k:dict(entry=v['entry'],decoded=v['decoded'])for k,v in row['blocks'].items()},sort_keys=True)
        groups.setdefault(key,[]).append(row['software'])
    result=dict(profiles=rows,groups=[dict(representative=v[0],members=v)for v in groups.values()])
    (OUT/'inventory.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    if args.native:
        for group in result['groups']:run_native(next(r for r in rows if r['software']==group['representative']))
    write_manifest(rows,result['groups'])
    print(len(rows),'profiles;',len(groups),'own operand/address groups;',[(r['software'],r['problems'])for r in rows if r['problems']],flush=True)

if __name__=='__main__':main()
