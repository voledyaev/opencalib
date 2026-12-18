"""Two-image DK2 class/cache/record/serialized-result proof; no source/image writes."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'data/re/797_dk2_cache'
def sha(data):return hashlib.sha256(data).hexdigest()
def run_measure(sw,roots):
    rows=json.loads((ROOT/'data/re/797_dk2_groups/recipe_manifest.json').read_text())['profiles'];row=next(r for r in rows if r['software']==sw);path=ROOT/'images/stock_public_797'/(sw+'.bin');data=path.read_bytes();assert sha(data)==row['source_sha256']
    with tempfile.TemporaryDirectory(prefix='797-dk2-cache-')as tmp:
        scripts=Path(tmp)/'scripts';scripts.mkdir();(scripts/'Probe797Dk2Cache.java').write_bytes((ROOT/'tools/ghidra/Probe797Dk2Cache.java').read_bytes())
        cmd=['/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless',tmp,'proof','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(scripts),'-postScript','Probe797Dk2Cache.java','measure',*[v for k,a in roots.items()for v in (k,hex(a))]]
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=180)
    output=result.stdout+result.stderr;lines=[l.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip()for l in output.splitlines()if '.java> 'in l]
    functions={};code={};calls=[]
    for line in lines:
        if line.startswith('CODE '):
            _,role,at,raw,*text=line.split();a=int(at,16);b=bytes.fromhex(raw);assert data[a:a+len(b)]==b;code.setdefault(role,[]).append(dict(address=a,raw=raw,text=' '.join(text)))
        elif line.startswith('FUNCTION '):
            _,role,start,end,n,returns=line.split();a,z=int(start,16),int(end,16);functions[role]=dict(start=a,end_exclusive=z,instructions=int(n),returns=int(returns),sha256=sha(data[a:z]))
        elif line.startswith('FUNCTION_CALL '):
            _,role,at,target=line.split();calls.append(dict(role=role,address=int(at,16),target=int(target,16)))
    modules=[dict(module=m[1],variant=int(m[2]),cases=int(m[3]))for line in lines if (m:=re.fullmatch(r'MODULE (\w+) variant=(\d+) cases=(\d+)',line))]
    artifact=dict(software=sw,module_cases=modules,source_sha256=sha(data),functions=functions,code=code,calls=calls,observations=lines,errors=[l for l in output.splitlines()if'ERROR'in l or'Exception'in l])
    (OUT/(sw+'_cfg.json')).write_text(json.dumps(artifact,indent=2)+'\n')
    if artifact['errors']:raise RuntimeError(sw+'\n'+'\n'.join(artifact['errors'])[-3000:])
    print(sw,len(functions),'routines',sum(f['instructions']for f in functions.values()),'instructions',flush=True)
    return artifact

def relocation():
    a=json.loads((OUT/'B120EQ16_cfg.json').read_text());b=json.loads((OUT/'B122HR91_cfg.json').read_text())
    canonical={r['software']:r for r in json.loads((ROOT/'data/re/797_dk2_groups/recipe_manifest.json').read_text())['profiles']}
    for sw,cfg in (('B120EQ16',a),('B122HR91',b)):
        image=(ROOT/'images/stock_public_797'/(sw+'.bin')).read_bytes()
        assert sha(image)==cfg['source_sha256']==canonical[sw]['source_sha256']
        assert cfg['functions']['activation']['start']==canonical[sw]['blocks']['class_load']['entry']-24
        for role,fn in cfg['functions'].items():
            assert sha(image[fn['start']:fn['end_exclusive']])==fn['sha256']
            for ins in cfg['code'][role]:
                raw=bytes.fromhex(ins['raw']);assert image[ins['address']:ins['address']+len(raw)]==raw
        for call in cfg['calls']:
            raw=image[call['address']:call['address']+4];assert raw[0]==0xda and (raw[1]<<16|int.from_bytes(raw[2:],'little'))==call['target']
    by_a={f['start']:r for r,f in a['functions'].items()};by_b={f['start']:r for r,f in b['functions'].items()}
    code={a['functions'][r]['start']:b['functions'][r]['start']for r in ('activation','reply','serializer','hold')};queue=list(code);words={}
    while queue:
        start=queue.pop();old_role,new_role=by_a[start],by_b[code[start]];old_fn,new_fn=a['functions'][old_role],b['functions'][new_role]
        assert old_fn['end_exclusive']-start==new_fn['end_exclusive']-code[start]
        for call in [c for c in a['calls']if c['role']==old_role]:
            own=next(c for c in b['calls']if c['role']==new_role and c['address']-code[start]==call['address']-start)
            if call['target']in code:assert code[call['target']]==own['target']
            else:code[call['target']]=own['target'];queue.append(call['target'])
    differences=[]
    for old,new in code.items():
        role_a,role_b=by_a[old],by_b[new];ca,cb=a['code'][role_a],b['code'][role_b];assert len(ca)==len(cb)
        covered_a=set();covered_b=set()
        for x,y in zip(ca,cb):
            raw,own=bytes.fromhex(x['raw']),bytes.fromhex(y['raw']);assert x['address']-old==y['address']-new and len(raw)==len(own)
            covered_a.update(range(x['address'],x['address']+len(raw)));covered_b.update(range(y['address'],y['address']+len(own)))
            if len(raw)==2 and raw!=own:
                assert (raw,own)in ((bytes.fromhex('ae32'),bytes.fromhex('be32')),(bytes.fromhex('af32'),bytes.fromhex('bf32')))
                differences.append(dict(old=x,own=y,kind='own FD64 lockbit10 to11'))
            elif len(raw)==4:
                assert raw[:2]==own[:2]
                if raw[0]not in(0xda,0xea,0x8a,0x9a):
                    v,w=int.from_bytes(raw[2:],'little'),int.from_bytes(own[2:],'little');assert v not in words or words[v]==w;words[v]=w
        assert covered_a==set(range(old,a['functions'][role_a]['end_exclusive'])) and covered_b==set(range(new,b['functions'][role_b]['end_exclusive']))
    assert len(code)==21 and len(differences)==2
    # Data pointer words keep their complete page/offset context. ROM page
    # bases remain fixed; all relocated offsets are explicit firmware operands.
    low_map={}
    for old,new in words.items():
        key=old&0x3fff;value=new&0x3fff
        assert key not in low_map or low_map[key]==value
        low_map[key]=value
    old_image=(ROOT/'images/stock_public_797/B120EQ16.bin').read_bytes();own_image=(ROOT/'images/stock_public_797/B122HR91.bin').read_bytes()
    data={}
    # Only the actual constants used by these native models enter the adapter.
    java=(ROOT/'tools/ghidra/Probe797Dk2Cache.java').read_text()
    assert not re.search(r'(ram|expected)\[0x[0-9a-f]+',java), 'unclassified absolute RAM model index'
    literals={int(m,16)for m in re.findall(r'D\((0x[0-9a-f]+)\)',java)}
    for value in literals:
        if 0xb0000<=value<0xd0000:
            key=value&0x3fff;assert key in low_map;data[value]=(value&~0x3fff)|low_map[key]
        elif value in words:data[value]=words[value]
    # Scratch/report buffers belong to the measured 9284/92B0/92D6 block.
    # Serializer destination is injected after that block, not an ECU transport claim.
    ram_offsets={int(m,16)for m in re.findall(r'R\((0x[0-9a-f]+)\)',java)}
    for offset in ram_offsets:
        if 0x1284<=offset<=0x1308:own_offset=offset+0x2e
        elif offset in (0x1255,0x1258):own_offset=offset+0x2e
        elif offset==0x434a:own_offset=offset+0x22
        elif 0x8000+offset in words:own_offset=words[0x8000+offset]&0x3fff
        else:own_offset=offset
        data[0xf0000+offset]=0xf0000+own_offset
    for value in (0x9284,0x928a,0x9300):data[value]=value+0x2e
    def word(image,at):return int.from_bytes(image[at:at+2],'little')
    sources={}
    for oldbase,ownbase,count in ((0xbc60e,data[0xbc60e],67),(0xbc466,data[0xbc466],116)):
        for index in range(count):
            at,own_at=oldbase+4*index,ownbase+4*index
            old=(word(old_image,at+2)<<14)|(word(old_image,at)&0x3fff);new=(word(own_image,own_at+2)<<14)|(word(own_image,own_at)&0x3fff)
            if old in (0xf8a0,0xf85c,0xf85d):
                assert old not in sources or sources[old]['own_address']==new
                sources[old]=dict(own_address=new,old_descriptor=at,own_descriptor=own_at)
    assert set(sources)=={0xf8a0,0xf85c,0xf85d} and sources[0xf85d]['own_address']==sources[0xf85c]['own_address']+1
    data.update({old:proof['own_address']for old,proof in sources.items()})
    assert literals<=data.keys(), 'unclassified native data adapter address'
    for offset in ram_offsets:
        # The only moved RAM words also have direct opcode operand evidence.
        if 0x8000+offset in words:assert data[0xf0000+offset]==0xf0000+(words[0x8000+offset]&0x3fff)
    ranges=[dict(old_start=old,old_end=a['functions'][by_a[old]]['end_exclusive'],own_start=new,own_end=b['functions'][by_b[new]]['end_exclusive'],old_sha256=a['functions'][by_a[old]]['sha256'],own_sha256=b['functions'][by_b[new]]['sha256'])for old,new in code.items()]
    result=dict(code_ranges=ranges,data={hex(k):hex(v)for k,v in data.items()},word_operands={hex(k):hex(v)for k,v in words.items()},lock_differences=differences,IRAM_pointer_evidence={hex(k):v for k,v in sources.items()},paired_CFG_instructions=2115)
    (OUT/'relocation_manifest.json').write_text(json.dumps(result,indent=2)+'\n');return result

def run_native(sw,reloc,factory=False):
    profiles=json.loads((ROOT/'data/re/797_dk2_groups/recipe_manifest.json').read_text())['profiles'];row=next(r for r in profiles if r['software']==sw);path=ROOT/'images/stock_public_797'/(sw+'.bin');data=path.read_bytes();assert sha(data)==row['source_sha256']
    own=sw=='B122HR91';ranges=reloc['code_ranges'];code=','.join(f"{r['old_start']:x}:{r['old_end']:x}:{r['own_start']if own else r['old_start']:x}"for r in ranges)
    # Explicitly retain identity entries in the EQ16 control; no fallback family adapter.
    mapping={int(k,16):(int(v,16)if own else int(k,16))for k,v in reloc['data'].items()};encoded=','.join(f'{k:x}:{v:x}'for k,v in mapping.items())
    patches=[','.join(f"{e['addr']:x}:{e['off']:x}"for e in edits)for edits in (row['class_edits'],row['recipe'])]
    with tempfile.TemporaryDirectory(prefix='797-dk2-cache-native-')as tmp:
        scripts=Path(tmp)/'scripts';scripts.mkdir();(scripts/'Probe797Dk2Cache.java').write_bytes((ROOT/'tools/ghidra/Probe797Dk2Cache.java').read_bytes())
        cmd=['/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless',tmp,'proof','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(scripts),'-postScript','Probe797Dk2Cache.java','native',sw,','.join(map(str,row['class_indices'])),*patches,code,encoded,'11'if own else'10',row['source_sha256']]
        if factory:cmd.append('factory')
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=600)
    output=result.stdout+result.stderr;lines=[l.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip()for l in output.splitlines()if '.java> 'in l]
    errors=[l for l in output.splitlines()if'ERROR'in l or'Exception'in l or'error:'in l]
    modules=[dict(module=m[1],variant=int(m[2]),cases=int(m[3]))for line in lines if (m:=re.fullmatch(r'MODULE (\w+) variant=(\d+) cases=(\d+)',line))]
    artifact=dict(software=sw,module_cases=modules,source_sha256=sha(data),variants=['stock','classes_only','full_existing22'],indices=row['class_indices'],observations=lines,errors=errors,hardware_executed=False,transport_executed=False,source_program_modified=False)
    suffix='_factory_native.json'if factory else'_native.json'
    (OUT/(sw+suffix)).write_text(json.dumps(artifact,indent=2)+'\n')
    expected=1440 if factory else 7248
    if errors or not any(l.startswith(f'RESULT {expected} two-image-profile DK2 cache scenarios passed')for l in lines):raise RuntimeError(sw+'\n'+'\n'.join(errors+lines[-12:])[-5000:])
    print(sw+f': {expected} class/cache/hold/reply/serialize scenarios passed'+(' (factory source1)'if factory else''),flush=True)

def summarize():
    profiles=[]
    recipes={r['software']:r for r in json.loads((ROOT/'data/re/797_dk2_groups/recipe_manifest.json').read_text())['profiles']}
    for sw in ('B120EQ16','B122HR91'):
        path=OUT/(sw+'_native.json')
        if not path.exists():return
        native=json.loads(path.read_text());assert not native['errors']
        assert any(line==f'RESULT 7248 two-image-profile DK2 cache scenarios passed; software={sw}'for line in native['observations'])
        cases=[dict(module=m[1],variant=int(m[2]),cases=int(m[3]))for line in native['observations']if (m:=re.fullmatch(r'MODULE (\w+) variant=(\d+) cases=(\d+)',line))]
        expected=[dict(module=module,variant=variant,cases=count)for variant in range(3)for module,count in ([('Capacity',96),('Update',384),('Hold',1248)]+([('ClassZero',1032)]if variant else[]))]
        assert cases==expected and sum(r['cases']for r in cases)==7248
        examples=[line for line in native['observations']if line.startswith('EXAMPLE ')]
        assert len(examples)==12
        for variant in (1,2):
            assert f'EXAMPLE variant={variant} index=15 cachedClass=3 status=2 mode=7 selected=1 cacheCount=1 serialized=014100000000'in examples
            assert f'EXAMPLE variant={variant} index=19 cachedClass=3 status=2 mode=7 selected=0 cacheCount=1 serialized=000000000000'in examples
        outcomes=[line for line in native['observations']if line.startswith('OUTCOMES ')]
        assert outcomes==[f'OUTCOMES Hold variant={v} cleared=1416 selected3=8568 selected7=0'for v in range(3)]
        native['module_cases']=cases;native['source_program_unchanged_verified']=True
        native['source_file_sha256_after']=sha((ROOT/'images/stock_public_797'/(sw+'.bin')).read_bytes());assert native['source_file_sha256_after']==native['source_sha256']
        path.write_text(json.dumps(native,indent=2)+'\n')
        cfg=json.loads((OUT/(sw+'_cfg.json')).read_text());data=(ROOT/'images/stock_public_797'/(sw+'.bin')).read_bytes()
        profiles.append(dict(software=sw,source_sha256=sha(data),existing_DK2_indices=recipes[sw]['class_indices'],recipe=recipes[sw]['recipe'],class_table_base=recipes[sw]['class_table_base'],code_guards=[dict(start=f['start'],end_exclusive=f['end_exclusive'],sha256=f['sha256'])for f in cfg['functions'].values()],ROM_code_guard=dict(start=0,end_exclusive=0xb0000,sha256=sha(data[:0xb0000])),native_scenarios=7248,module_cases=cases,serialized_examples=examples,hold_outcomes=outcomes,reply_invocations=15936,serializer_invocations=13888,hardware_executed=False,transport_executed=False,runtime_DPP_context_verified=False,source_file_unchanged=True))
    factory_profiles=[]
    for sw in ('B120EQ16','B122HR91'):
        path=OUT/(sw+'_factory_native.json')
        if not path.exists():return
        native=json.loads(path.read_text());assert not native['errors']
        assert f'RESULT 1440 two-image-profile DK2 cache scenarios passed; software={sw}'in native['observations']
        expected=[dict(module=module,variant=variant,cases=count)for variant in range(3)for module,count in [('Capacity',96),('Update',384)]]
        assert native['module_cases']==expected
        image=(ROOT/'images/stock_public_797'/(sw+'.bin')).read_bytes();assert sha(image)==native['source_sha256']
        native['source_program_unchanged_verified']=True;native['source_file_sha256_after']=sha(image);native['source_selector']=1
        native['memory_only_recipe_and_input_overlays']=True
        path.write_text(json.dumps(native,indent=2)+'\n')
        factory_profiles.append(dict(software=sw,source_selector=1,native_scenarios=1440,module_cases=expected,native_evidence=path.name))
    (OUT/'factory_source_manifest.json').write_text(json.dumps(dict(profiles=factory_profiles,total_native_scenarios=2880,scope='extra own factory source-selector1 capacity/update; no repeat hold matrix'),indent=2)+'\n')
    (OUT/'proof_manifest.json').write_text(json.dumps(dict(profiles=profiles,total_native_scenarios=17376,primary_native_scenarios=14496,factory_source1_scenarios=2880,factory_source1_profiles=factory_profiles,scope='2 exact factory variants; current ROM classes vs existing RAM records, bounded hold and report serialization',physical_DK2_off_verified=False),indent=2)+'\n')

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--measure',action='store_true');parser.add_argument('--native',action='store_true');parser.add_argument('--factory-only',action='store_true');args=parser.parse_args();OUT.mkdir(parents=True,exist_ok=True)
    if args.measure:
        run_measure('B120EQ16',dict(activation=0x448aa,reply=0x463d0,serializer=0x4658c,hold=0xa9b18))
        run_measure('B122HR91',dict(activation=0x46906,reply=0x4842c,serializer=0x485e8,hold=0xa9646))
    reloc=relocation()
    if args.native:
        for sw in ('B120EQ16','B122HR91'):run_native(sw,reloc)
    if args.native or args.factory_only:
        for sw in ('B120EQ16','B122HR91'):run_native(sw,reloc,factory=True)
    summarize()

if __name__=='__main__':main()
