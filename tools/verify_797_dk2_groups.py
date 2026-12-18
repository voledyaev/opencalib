"""Own DK2 recipe/application paths; no hardware-off claim or source/image writes."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

from opencalib import markup

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'data/re/797_dk2_groups'
SLICES={'writer':(0x2783e,16),'window':(0xa23be,62),'selector':(0x3c8b2,198),'history':(0x4148c,26)}
def sha(data):return hashlib.sha256(data).hexdigest()
def u16(b,at):return int.from_bytes(b[at:at+2],'little')
def allfind(data,raw):return [m.start()for m in re.finditer(re.escape(raw),data[:0xb0000])]
def op_records():
    records={k:[]for k in SLICES}
    for line in json.loads((OUT/'B120EQ16_cfg.json').read_text()):
        if line.startswith('CODE '):
            _,role,at,raw,*text=line.split()
            if role in records:records[role].append((int(at,16)-SLICES[role][0],bytes.fromhex(raw)))
    return records

def template(ref,role,records,start_size=None):
    start,size=start_size or SLICES[role];body=ref[start:start+size];variable=set()
    for offset,raw in records[role]:
        op=raw[0]
        if len(raw)==4 and op in (0xe6,0xc2,0xf2,0xf3,0xf6,0xf7,0x43,0x75,0x65,0xf4):variable.update((offset+2,offset+3))
        if op==0xda:variable.update(range(offset+1,offset+4))
        if len(raw)==2 and op&15 in(14,15) and raw[1]==0x29:variable.update((offset,offset+1))
        if op==0x9a and raw[1]==0x29:variable.update((offset+1,offset+3))
        if op==0x4a:variable.update((offset+2,offset+3))
    if role=='selector':variable.update((size-70,size-69)) # guarded unreachable state-clear operand, not native CFG evidence
    return re.compile(b''.join(b'.'if i in variable else re.escape(bytes([v]))for i,v in enumerate(body)),re.S)

def remapped_word(b,ref,records,old):
    values=[]
    for off,raw in records:
        if len(raw)==4 and raw[0]in(0xe6,0xc2,0xf2,0xf3,0xf6,0xf7,0x43,0x75,0x65)and u16(raw,2)==old:
            assert b[off:off+2]==raw[:2], ('operand opcode differs',off,raw.hex(),b[off:off+4].hex())
            values.append(u16(b,off+2))
    assert values and len(set(values))==1,(hex(old),values)
    return values[0]

def inventory():
    ref=(ROOT/'images/stock_public_797/B120EQ16.bin').read_bytes();records=op_records();templates={role:template(ref,role,records)for role in SLICES}
    hr=(ROOT/'images/stock_public_797/B122HR91.bin').read_bytes()
    newrecords=[]
    for line in json.loads((OUT/'B122HR91_selector_cfg.json').read_text()):
        if line.startswith('CODE '):
            _,role,at,raw,*text=line.split();newrecords.append((int(at,16)-0x3e5fc,bytes.fromhex(raw)))
    newtemplate=template(hr,'selector',{'selector':newrecords},(0x3e5fc,218))
    scalars={r['software']:r for r in json.loads((ROOT/'data/re/797_scalar_groups/scalar_manifest.json').read_text())['profiles']}
    rows=[]
    for cp in json.loads((ROOT/'data/re/797_groups/guardmanifest_all.json').read_text())['profiles']:
        sw=cp['software'];data=(ROOT/'images/stock_public_797'/(sw+'.bin')).read_bytes();assert sha(data)==cp['source_sha256'];entry=markup.get(sw);fn=entry['functions'].get('dk2')
        row=dict(software=sw,source_sha256=sha(data),stock_checksum_status=cp['stock_checksum_status'],stock_checksum_differences=cp['stock_checksum_differences'],problems=[])
        if not fn:row['status']='existing_recipe_absent';rows.append(row);continue
        edits=fn['edits'];row['recipe']=edits;row['stock_byte_mismatches']=[dict(e,actual=data[e['addr']])for e in edits if data[e['addr']]!=e['stock']]
        assert len(edits)==22 and not row['stock_byte_mismatches'],sw
        classes=[e for e in edits if e['addr']>=0xb9000];app=[e for e in edits if e not in classes];assert len(classes)==4 and len(app)==18
        base=classes[0]['addr']-15;assert [e['addr']-base for e in classes]==[15,16,19,31] and all(e['stock']==3 and e['off']==0 for e in classes)
        assert all(e['off']==255 for e in app[2:10])and all(e['off']==0 for e in app[10:])
        upper,lower=app[2]['addr'],app[10]['addr'];assert [e['addr']for e in app[2:10]]==list(range(upper,upper+8)) and [e['addr']for e in app[10:]]==list(range(lower,lower+8))
        blocks={};found={}
        for role in ('window','writer','selector','history'):
            hits=list(templates[role].finditer(data[:0xb0000]))
            if role=='selector':
                hits=[m for m in hits if m.start()==scalars[sw]['blocks']['hysteresis0']['end_exclusive']]
                if not hits:
                    hits=[m for m in newtemplate.finditer(data[:0xb0000])if m.start()==scalars[sw]['blocks']['hysteresis0']['end_exclusive']+52]
                    row['selector_variant']='extra_RAM_gate'
                else:row['selector_variant']='EQ16'
            if role=='window':hits=[m for m in hits if (u16(m.group(),6)<<14)+u16(m.group(),2)==lower and (u16(m.group(),28)<<14)+u16(m.group(),24)==upper]
            if role=='writer' and 'window' in found:hits=[m for m in hits if u16(m.group(),14)==u16(found['window'],10)]
            if len(hits)!=1:row['problems'].append(dict(role=role,typed_hits=len(hits)));continue
            m=hits[0];found[role]=m.group();blocks[role]=dict(entry=m.start(),end_exclusive=m.end(),sha256=sha(m.group()))
        row.update(class_edits=classes,application_edits=app,class_table_base=base,class_indices=[15,16,19,31],blocks=blocks)
        if row['problems']:row['status']='binding_not_established';rows.append(row);continue
        w,c,s,h=(found[k]for k in('writer','window','selector','history'))
        axis=(w[9]<<16)|u16(w,10);lookup=(c[13]<<16)|u16(c,14);assert (c[35]<<16)|u16(c,36)==lookup
        axis_body=data[axis:axis+56];lookup_body=data[lookup:lookup+38];assert axis_body==ref[0x21e06:0x21e3e] and lookup_body==ref[0x2291a:0x22940]
        assert allfind(data,axis_body)==[axis] and allfind(data,lookup_body)==[lookup]
        sr=newrecords if row['selector_variant']=='extra_RAM_gate' else records['selector']
        old=(0x1dbd,0x82fa,0xb07a,0x1dc9,0x9073,0x1dc6)if row['selector_variant']=='extra_RAM_gate'else(0x1d38,0x82d8,0xb078,0x1d40,0x9043,0x1d3d)
        decoded=dict(axis_helper=axis,lookup_helper=lookup,axis_header=0xb8000+u16(w,2),axis_source=u16(w,6),coordinate=u16(w,14),sample_source=u16(c,18),window_output=u16(c,50),lower=lower,upper=upper,
                     selector=0xb0000+remapped_word(s,ref,sr,old[0]),state=remapped_word(s,ref,sr,old[1]),gate=remapped_word(s,ref,sr,old[2]),thermal=0xf4000+remapped_word(s,ref,sr,0x2b),thermal_threshold=0xb0000+remapped_word(s,ref,sr,old[3]),counter=remapped_word(s,ref,sr,old[4]),counter_threshold=0xb0000+remapped_word(s,ref,sr,old[5]),history=0xf4000+u16(h,12))
        assert u16(c,10)==u16(c,32)==decoded['coordinate'] and u16(c,40)==decoded['sample_source'] and u16(c,60)==decoded['window_output']
        # The two calibrated byte slots are bound to their own selector/counter reads.
        assert [e['addr']for e in app[:2]]==[decoded['counter_threshold'],decoded['thermal_threshold']]
        decoded['gate5_state']=remapped_word(s,ref,sr,0x82fb)if row['selector_variant']=='extra_RAM_gate'else decoded['state']
        decoded['extra_gate_state']=decoded['gate5_state']if row['selector_variant']=='extra_RAM_gate'else 0
        sets=[(off,raw)for off,raw in sr if len(raw)==2 and raw[0]&15==15 and raw[1]==0x29];assert len(sets)==1
        off,_=sets[0];flag_code=s[off:off+2];assert flag_code[0]&15==15 and flag_code[1]<0x80
        decoded.update(flag_word=0xfd00+2*flag_code[1],flag0=flag_code[0]>>4,flag1=s[-1]&15)
        assert h[1]==flag_code[1] and h[3]>>4==decoded['flag0'] and s[-2]==flag_code[1] and s[-1]>>4==6
        assert u16(h,24)==u16(h,12) and u16(h,12)<0x4000
        header=decoded['axis_header'];assert data[header]==8 and all(a<b for a,b in zip(data[header+1:header+8],data[header+2:header+9]))
        class_pattern=re.compile(rb'\xf4\x80..\xc0\x84\xf4\xc4'+re.escape((base&0x3fff).to_bytes(2,'little')),re.S);class_hits=list(class_pattern.finditer(data[:0xb0000]));assert len(class_hits)==1,(sw,'classload',len(class_hits))
        cm=class_hits[0];blocks['class_load']=dict(entry=cm.start(),end_exclusive=cm.end(),sha256=sha(cm.group()));decoded['class_stack_offset']=u16(cm.group(),2)
        assert all(0xb0000<=decoded[k]<0xc0000 for k in ('axis_header','lower','upper','selector','counter_threshold','thermal_threshold'))
        assert 0xf4000<=decoded['history']<0xf8000 and decoded['class_stack_offset']<=0x20
        row.update(status='bound',decoded=decoded,axis_values=list(data[header+1:header+9]),axis_sha256=sha(data[header:header+9]),factory_selector_value=data[decoded['selector']],full_helpers=dict(axis=dict(start=axis,end_exclusive=axis+56,sha256=sha(axis_body)),lookup=dict(start=lookup,end_exclusive=lookup+38,sha256=sha(lookup_body))),code_guard=dict(start=0,end_exclusive=0xb0000,sha256=sha(data[:0xb0000])))
        row['same_address_cross_recipe_fields']=[dict(function=name,address=e['addr'])for name,other in entry['functions'].items()if name!='dk2'for e in edits if e['addr']in{v['addr']for v in other['edits']}]
        rows.append(row)
    return rows

def physical(logical):return 0xf0000+(logical&0x3fff)if logical<0xc000 else logical

def native_parameters(row):
    d=row['decoded'];b=row['blocks']
    return [d['axis_helper'],d['lookup_helper'],b['writer']['entry'],b['window']['entry'],b['selector']['entry'],b['selector']['end_exclusive'],b['history']['entry'],d['axis_header'],d['axis_source'],physical(d['coordinate']),d['sample_source'],physical(d['window_output']),d['lower'],d['upper'],d['selector'],physical(d['state']),physical(d['gate']),d['thermal'],d['thermal_threshold'],physical(d['counter']),d['counter_threshold'],d['history'],d['flag_word'],d['flag0'],d['flag1'],physical(d['gate5_state']),physical(d['extra_gate_state'])if d['extra_gate_state']else 0,b['class_load']['entry'],b['class_load']['end_exclusive'],d['class_stack_offset'],row['class_table_base']]

def run_native(row):
    sw=row['software'];data=(ROOT/'images/stock_public_797'/(sw+'.bin')).read_bytes();parameters=native_parameters(row)
    patches=[','.join(f"{e['addr']:x}:{e['off']:x}"for e in edits)for edits in (row['class_edits'],row['recipe'])]
    with tempfile.TemporaryDirectory(prefix='797-dk2-native-')as tmp:
        scripts=Path(tmp)/'scripts';scripts.mkdir();(scripts/'Probe797Dk2Groups.java').write_bytes((ROOT/'tools/ghidra/Probe797Dk2Groups.java').read_bytes())
        cmd=['/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless',tmp,'proof','-import',str(ROOT/'images/stock_public_797'/(sw+'.bin')),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(scripts),'-postScript','Probe797Dk2Groups.java',*patches,*[hex(p)for p in parameters]]
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=180)
    output=result.stdout+result.stderr;lines=[line.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip()for line in output.splitlines()if '.java> 'in line]
    match=next((re.fullmatch(r'RESULT (\d+) own DK2 cases passed; class=(\d+) window=(\d+) factory=(\d+) direct=(\d+) sequence=(\d+)',line)for line in lines if line.startswith('RESULT ')),None)
    if match is None or 'ERROR'in output:
        (OUT/(sw+'_failure.json')).write_text(json.dumps(dict(software=sw,source_sha256=sha(data),invocation_parameters=parameters,observations=lines,errors=[line for line in output.splitlines()if 'Exception'in line or 'ERROR'in line]),indent=2)+'\n')
        raise RuntimeError(sw+'\n'+'\n'.join(l for l in output.splitlines()if any(k in l for k in ['ERROR','Exception','RESULT','TRACE','Probe797Dk2Groups.java:']))[-4000:])
    measured={};covered={};unreached={}
    for line in lines:
        if line.startswith('CODE '):
            _,role,address,raw,*text=line.split();a=int(address,16);b=bytes.fromhex(raw);assert data[a:a+len(b)]==b;covered.setdefault(role,set()).update(range(a,a+len(b)))
        elif line.startswith('UNREACHED '):
            _,role,address=line.split();unreached.setdefault(role,set()).add(int(address,16))
        elif line.startswith(('FUNCTION ','SLICE ')):
            _,role,start,end,n,returns=line.split();a,z=int(start,16),int(end,16);assert covered[role]|unreached.get(role,set())==set(range(a,z))
            measured[role]=dict(start=a,end_exclusive=z,sha256=sha(data[a:z]),instructions=int(n),returns=int(returns),unreached_bytes=sorted(unreached.get(role,set())))
    assert set(measured)=={'axis','lookup','writer','window','selector','history','class_load'}
    assert len(measured['selector']['unreached_bytes'])==8 and all(not v['unreached_bytes']for k,v in measured.items()if k!='selector')
    for role,block in row['blocks'].items():assert measured[role]['sha256']==block['sha256']
    for role,helper in row['full_helpers'].items():assert measured[role]['sha256']==helper['sha256'] and measured[role]['start']==helper['start'] and measured[role]['end_exclusive']==helper['end_exclusive']
    counts=dict(zip(('total','class','window','factory','direct','sequence'),map(int,match.groups())));assert counts['total']==sum(v for k,v in counts.items()if k!='total')
    (OUT/(sw+'_native.json')).write_text(json.dumps(dict(software=sw,source_sha256=sha(data),invocation_parameters=parameters,class_patch=patches[0],full_patch=patches[1],case_counts=counts,measured=measured,observations=lines,hardware_executed=False,runtime_DPP_context_verified=False,full_ecu_controller_executed=False,checksum_recomputed_in_probe=False),indent=2)+'\n');print(sw+': '+match[0],flush=True)

def write_manifest(inventory_result):
    rows=inventory_result['profiles'];profiles=[];totals={};representatives={}
    for group in inventory_result['groups']:
        rep=next(r for r in rows if r['software']==group['representative']);path=OUT/(rep['software']+'_native.json')
        if not path.exists():return
        evidence=json.loads(path.read_text());assert evidence['source_sha256']==rep['source_sha256'] and evidence['invocation_parameters']==native_parameters(rep)
        expected_factory=576 if rep['decoded']['extra_gate_state']else 288
        assert evidence['case_counts']==dict(total=expected_factory+444,**{'class':12},window=390,factory=expected_factory,direct=30,sequence=12)
        for key,value in evidence['case_counts'].items():totals[key]=totals.get(key,0)+value
        representatives[rep['software']]=dict(native_evidence=path.name,case_counts=evidence['case_counts'],source_sha256=rep['source_sha256'])
        for sw in group['members']:
            row=next(r for r in rows if r['software']==sw);assert native_parameters(row)==native_parameters(rep)
            assert row['blocks']==rep['blocks'] and row['full_helpers']==rep['full_helpers']
            assert row['factory_selector_value']==rep['factory_selector_value'] and row['application_edits'][1]['stock']==rep['application_edits'][1]['stock']
            proof=dict(row);proof.update(native_representative=rep['software'],native_evidence=path.name,full_code_slices_and_helpers_equal_native_representative=True,
                factory_branch='thermal_selected'if row['factory_selector_value']&1 else'thermal_bypassed',
                thermal_change_direction='expands_strict_less_predicate'if row['application_edits'][1]['off']>row['application_edits'][1]['stock']else'shrinks_strict_less_predicate',
                physical_DK2_off_verified=False,runtime_DPP_context_verified=False,
                transfer_basis='own complete consumer/helper byte equality, decoded operands, own recipe pointer and stock bytes; same factory selector value and thermal stock threshold; native stock reference is representative only')
            profiles.append(proof)
    profiles.extend(r for r in rows if r['status']!='bound');assert len(profiles)==42 and len(representatives)==17
    (OUT/'recipe_manifest.json').write_text(json.dumps(dict(profiles=profiles,groups=inventory_result['groups'],native_representatives=representatives,native_case_counts=totals,scope='40 existing 22-byte DK2 recipes; 2 absent; application/raw class-read evidence only',hardware_executed=False),indent=2)+'\n')

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--native',action='store_true');args=parser.parse_args()
    OUT.mkdir(exist_ok=True,parents=True);rows=inventory();groups={}
    for r in rows:
        if r['status']!='bound':continue
        key=json.dumps(dict(blocks=r['blocks'],decoded=r['decoded'],helpers=r['full_helpers'],factory_selector=r['factory_selector_value'],thermal_stock=r['application_edits'][1]['stock']),sort_keys=True);groups.setdefault(key,[]).append(r['software'])
    result=dict(profiles=rows,groups=[dict(representative=v[0],members=v)for v in groups.values()]);(OUT/'inventory.json').write_text(json.dumps(result,indent=2)+'\n')
    if args.native:
        for group in result['groups']:run_native(next(r for r in rows if r['software']==group['representative']))
    write_manifest(result)
    print(len(rows),'profiles;',len(groups),'groups;',[(r['software'],r['status'],r.get('problems'))for r in rows if r['status']!='bound'])

if __name__=='__main__':main()
