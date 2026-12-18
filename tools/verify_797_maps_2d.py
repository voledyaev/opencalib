"""Offline per-image 797 2D composition audit. Never writes firmware or catalogues."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'data/re/797_maps_2d'
def sha(data):return hashlib.sha256(data).hexdigest()
def word(data,at):return struct.unpack_from('<H',data,at)[0]
def matches(data,body):
    result=[];at=0
    while (at:=data.find(body,at,0xb0000))>=0:result.append(at);at+=1
    return result

def template(body,variable):
    return re.compile(b''.join(b'.' if any(a<=i<b for a,b in variable)else re.escape(bytes([v]))for i,v in enumerate(body)),re.S)

def inventory():
    reference=(ROOT/'images/stock_public_797/B120EQ16.bin').read_bytes()
    axis=reference[0x221f6:0x22278];lookup=reference[0x2351c:0x23590]
    consumer=template(reference[0x3bfe0:0x3c016],[(6,8),(16,18),(22,24),(26,28),(30,32),(34,40),(52,54)])
    writer=template(reference[0x278da:0x2791a],[(2,4),(6,8),(10,12),(18,24),(30,32),(34,36),(38,40),(42,44),(50,56),(62,64)])
    out=[]
    for profile in json.loads((ROOT/'data/re/797_groups/guardmanifest_all.json').read_text())['profiles']:
        sw=profile['software'];data=(ROOT/'images/stock_public_797'/(sw+'.bin')).read_bytes()
        assert sha(data)==profile['source_sha256'] and len(data)==0xd0000 and data[0xb8337:0xb833f].decode()==sw
        aa=matches(data,axis);ll=matches(data,lookup);assert len(aa)==len(ll)==1,(sw,aa,ll)
        cc=list(consumer.finditer(data[:0xb0000]));assert len(cc)==1,(sw,len(cc))
        cm=cc[0];c=cm.group();ch=0xf4000+word(c,6);rh=0xf4000+word(c,16)
        assert c[36]==0xda and (c[37]<<16|word(c,38))==ll[0]
        count=(word(c,34)<<14)+word(c,30);values=(word(c,26)<<14)+word(c,22)
        ww=[]
        for wm in writer.finditer(data[:0xb0000]):
            w=wm.group()
            if word(w,18)==ch-0xf4000 and word(w,50)==rh-0xf4000:
                assert word(w,30)==word(w,18) and word(w,62)==word(w,50)
                assert w[20]==w[52]==0xda and (w[21]<<16|word(w,22))==(w[53]<<16|word(w,54))==aa[0]
                ww.append(wm)
        assert len(ww)==1,(sw,'writers',len(ww))
        wm=ww[0];w=wm.group();col=(word(w,6)<<14)+word(w,2);row=(word(w,38)<<14)+word(w,34)
        assert col==count
        assert all(word(c,at)<0x4000 for at in (22,30)) and all(word(w,at)<0x4000 for at in (2,34))
        assert all(0x2c<=word(c,at)<=0x2f for at in (26,34)) and all(0x2c<=word(w,at)<=0x2f for at in (6,38))
        nr,nc=data[row],data[col];assert (nr,nc)==(12,16),(sw,nr,nc)
        for address,n in [(row,nr),(col,nc)]:
            vector=data[address+1:address+1+n];assert len(vector)==n and all(a<b for a,b in zip(vector,vector[1:]))
        for start,size in [(values,nr*nc),(row,nr+1),(col,nc+1)]:
            assert 0xb0000<=start and start+size<=0xb7800 and (start&0x3fff)+size<=0x4000
        group_key=(aa[0],ll[0],word(w,10),word(w,42),ch,rh,0xf4000+word(c,52))
        out.append(dict(software=sw,source_sha256=sha(data),axis_helper=aa[0],lookup_helper=ll[0],
            axis_helper_sha256=sha(axis),lookup_helper_sha256=sha(lookup),axis_writer=wm.start(),axis_writer_end=wm.end(),axis_writer_sha256=sha(w),
            consumer=cm.start(),consumer_end=cm.end(),consumer_sha256=sha(c),column_count_address=col,row_count_address=row,
            column_axis=col+1,row_axis=row+1,values=values,rows=nr,columns=nc,row_stride=nc,
            column_input=word(w,10),row_input=word(w,42),column_ram=ch,row_ram=rh,output_ram=0xf4000+word(c,52),
            group_key=list(group_key),code_guard=dict(start=0,end_exclusive=0xb0000,sha256=sha(data[:0xb0000])),
            row_axis_values=list(data[row+1:row+1+nr]),column_axis_values=list(data[col+1:col+1+nc]),
            values_sha256=sha(data[values:values+nr*nc]),row_axis_sha256=sha(data[row+1:row+1+nr]),column_axis_sha256=sha(data[col+1:col+1+nc]),
            axis_helper_end=aa[0]+len(axis),lookup_helper_end=ll[0]+len(lookup),
            reference_checksum_matches=profile['stock_checksum_status']=='matches',stock_checksum_status=profile['stock_checksum_status'],
            stock_checksum_differences=profile.get('stock_checksum_differences'),purpose='unknown',hardware_verified=False))
    return out

def run_native(row):
    sw=row['software'];data=(ROOT/'images/stock_public_797'/(sw+'.bin')).read_bytes()
    keys=('axis_helper','lookup_helper','axis_writer','consumer','row_count_address','column_count_address','values','row_input','column_input','row_ram','column_ram','output_ram')
    with tempfile.TemporaryDirectory(prefix='797-2d-native-')as tmp:
        scripts=Path(tmp)/'scripts';scripts.mkdir();(scripts/'Probe797Maps2d.java').write_bytes((ROOT/'tools/ghidra/Probe797Maps2d.java').read_bytes())
        cmd=['/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless',tmp,'proof','-import',str(ROOT/'images/stock_public_797'/(sw+'.bin')),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(scripts),'-postScript','Probe797Maps2d.java',*[hex(row[k])for k in keys]]
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=240)
    output=result.stdout+result.stderr
    lines=[line.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip()for line in output.splitlines()if '.java> 'in line]
    if result.returncode or 'ERROR'in output or not any(line.startswith('RESULT 256 axis-writer cases; 410 composition cases;')for line in lines):
        raise RuntimeError(sw+'\n'+'\n'.join(line for line in output.splitlines()if any(k in line for k in ['ERROR','Exception','RESULT','Probe797Maps2d.java:']))[-4000:])
    functions={};covered={}
    for line in lines:
        if line.startswith('CODE '):
            _,role,address,raw,*text=line.split();a=int(address,16);b=bytes.fromhex(raw);assert data[a:a+len(b)]==b
            covered.setdefault(role,set()).update(range(a,a+len(b)))
        if line.startswith('FUNCTION '):
            _,role,start,end,count,returns=line.split();a=int(start,16);z=int(end,16);assert covered[role]==set(range(a,z))
            functions[role]=dict(start=a,end_exclusive=z,sha256=sha(data[a:z]),instructions=int(count),returns=int(returns))
    assert functions['axis']['sha256']==row['axis_helper_sha256'] and functions['lookup']['sha256']==row['lookup_helper_sha256']
    (OUT/(sw+'_native.json')).write_text(json.dumps(dict(software=sw,source_sha256=sha(data),invocation_parameters={k:row[k]for k in keys},group_key=row['group_key'],functions=functions,axis_writer_cases=256,composition_cases=410,observations=lines,hardware_executed=False,whole_caller_executed=False,call_rets_bridges_explicit=True),indent=2)+'\n')
    print(sw+': 256 axis +410 native compositions passed; helpers full CFG byte checked',flush=True)

def write_manifest(rows,groups):
    profiles=[]
    for members in groups.values():
        representative=members[0]['software'];path=OUT/(representative+'_native.json')
        if not path.exists():return
        evidence=json.loads(path.read_text());assert evidence['source_sha256']==members[0]['source_sha256']
        assert evidence['axis_writer_cases']==256 and evidence['composition_cases']==410
        if evidence.get('group_key')!=members[0]['group_key']:return
        for row in members:
            profile=dict(row);profile['native_representative']=representative;profile['native_evidence']=path.name
            profile['full_helper_bytes_equal_native_representative']=True
            profile['own_slices_typed_operands_validated']=True
            profile['enclosing_caller_execution_verified']=False
            profile['transfer_basis']='exact full helpers; own complete preserving slices with decoded operands; same measured RAM binding group; own axes and bounds'
            profiles.append(profile)
    assert len(profiles)==42
    (OUT/'layout_manifest.json').write_text(json.dumps(dict(schema=1,scope='one separate-u8 12x16 2D composition per canonical word profile',profiles=profiles,profile_count=42,native_representative_count=10,native_axis_writer_cases=2560,native_composition_cases=4100,hardware_verified=False),indent=2)+'\n')

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--native',action='store_true');args=parser.parse_args();OUT.mkdir(exist_ok=True,parents=True)
    rows=inventory();groups={}
    for row in rows:groups.setdefault(tuple(row['group_key']),[]).append(row)
    (OUT/'inventory.json').write_text(json.dumps(dict(profiles=rows,groups=[dict(representative=v[0]['software'],members=[r['software']for r in v],parameters=list(k))for k,v in groups.items()]),indent=2)+'\n')
    print(f'{len(rows)} profiles; {len(groups)} operand/helper-address groups; exact full helpers and own preserving slices',flush=True)
    if args.native:
        for members in groups.values():run_native(members[0])
    write_manifest(rows,groups)

if __name__=='__main__':main()
