"""Inventory exact M73 Bosch indexed-table bindings; never infer writable areas."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'data/re/m73_bosch_map_groups'
sys.path.insert(0,str(ROOT/'src'))
from opencalib import checksum_m73_crc as crc
GH='/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless'

def require(v,m):
 if not v: raise ValueError(m)
def sha(d):return hashlib.sha256(d).hexdigest()
def u16(d,a):return struct.unpack_from('<H',d,a)[0]
def ptr(d,a):return u16(d,a)|(u16(d,a+2)<<16)
def guard(d,a,n):
 require(0<=a<a+n<=len(d),'guard outside image')
 return dict(addr=a,size=n,sha256=sha(d[a:a+n]))
def unique(d,b):
 at=d.find(b);require(at>=0 and d.find(b,at+1)<0,'nonunique/missing full helper');return at

def reference(sw,root):
 d=(ROOT/'images/stock_public_c166'/f'{sw}.bin').read_bytes()
 j=json.loads((ROOT/'data/re/m73_bosch_maps'/f'{sw}.json').read_text());g=j['functions'][hex(root)]['cfg_guards']
 require(len(g)==1 and g[0]['addr']==root,'reference CFG not contiguous')
 return d[root:root+g[0]['size']]

LOOKUP=re.compile(re.escape(bytes.fromhex('5c28d7100000f2f2'))+rb'(..)'+re.escape(bytes.fromhex('f2f1'))+rb'(..)'+re.escape(bytes.fromhex('0018dc12d4310200a841db00')),re.S)
def call(target):return bytes([0xda,target>>16])+(target&65535).to_bytes(2,'little')
def callslice(d,index,target):
 options=[]
 for prefix in [bytes.fromhex('e6f8')+index.to_bytes(2,'little')]+([bytes([0xe0,(index<<4)|8])] if index<16 else []):
  needle=prefix+call(target)
  options.extend(dict(addr=m.start(),size=len(needle)) for m in re.finditer(re.escape(needle),d) if m.start()%2==0 and m.start()<0x70000)
 return options

def axis(d,address,n,base,axishelper):
 require(address+38<len(d) and u16(d,address+28)+1==n,'axis count differs')
 mirror=ptr(d,address+34);values=address+u16(d,address+6);require(values+2*n<len(d) and mirror+2*n<len(d),'axis data outside ROM')
 require(d[values:values+2*n]==d[mirror:mirror+2*n],'axis inline/mirror differs; no transfer')
 raw=list(struct.unpack_from('<%dH'%n,d,values));signed=[v-65536 if v>=32768 else v for v in raw]
 require(all(a<b for a,b in zip(signed,signed[1:])),'axis not signed-increasing')
 slots=[base+m.start() for m in re.finditer(re.escape(address.to_bytes(4,'little')),d[base:base+0x3000]) if m.start()%4==0]
 options=[(slot,c) for slot in slots for c in callslice(d,(slot-base)//4,axishelper)]
 require(options,'no own axis caller')
 slot,cs=options[0];step=u16(d,address+16);lo,hi=signed[0],signed[-1];require(step>0,'zero bucket step')
 lut=address+u16(d,address+10);lutn=(hi-lo-1)//step+1
 require(values+2*n<=lut and lut+lutn<=len(d),'inline/LUT overlap or truncated LUT')
 require([v-65536 if v>=32768 else v for v in [u16(d,address+20),u16(d,address+24)]]==[lo,hi],'axis header extrema differ')
 import bisect
 for offset in range(lutn):
  left=lo+offset*step;right=min(hi-1,left+step-1)
  expected=max(0,bisect.bisect_right(signed,left)-1)
  require(expected==max(0,bisect.bisect_right(signed,right)-1) and d[lut+offset]==expected,'axis bucket LUT differs from breakpoint ownership')
 return dict(descriptor=address,count=n,values=values,raw_u16=raw,signed16=signed,
  mirror_values=mirror,mirror_guard=guard(d,mirror,2*n),inline_offset=u16(d,address+6),mirror_equivalent=True,
  packed=ptr(d,address+12),index=(slot-base)//4,slot=guard(d,slot,4),caller=guard(d,cs['addr'],cs['size']),
  guards=[guard(d,address,38),guard(d,values,2*n),guard(d,lut,lutn)])

def table_candidates(d,crc_field,base,axishelper,dispatch,*,full_catalog=False):
 pattern=re.compile(re.escape(bytes.fromhex('e6f8'))+rb'(..)'+re.escape(call(dispatch)),re.S)
 candidates=[]
 for q in pattern.finditer(d):
  if q.start()%2 or q.start()>=0x70000:continue
  index=u16(q[1],0);slot=base+4*index
  if slot+4>=len(d):continue
  desc=ptr(d,slot)
  if desc+40>=len(d) or u16(d,desc+4)!=2:continue
  mode=u16(d,desc+6)
  if mode not in (1,2):continue
  nx=u16(d,desc+14);ny=1 if mode==1 else u16(d,desc+16)
  if full_catalog:
   # The cached packed index has eight index bits and eight fraction bits.
   if not 2<=nx<=256 or (mode==2 and not 2<=ny<=256):continue
  elif not (3<=nx<=20 and (mode==1 or nx==ny==8)):continue
  va=ptr(d,desc+(26 if mode==1 else 36))
  lookahead=2 if mode==1 else 2*(nx+1)
  if va+2*nx*ny+(lookahead if full_catalog else 2*(nx+1))>crc_field:continue
  try:
   axes=[axis(d,ptr(d,desc+(18 if mode==1 else 20)),nx,base,axishelper)]
   if mode==2:axes.append(axis(d,ptr(d,desc+24),ny,base,axishelper))
   require([ptr(d,desc+(22 if mode==1 else 28)+4*k) for k in range(len(axes))]==[a['packed'] for a in axes],'cached pointer mismatch')
  except ValueError:continue
  vals=list(struct.unpack_from('<%dH'%(nx*ny),d,va))
  if not full_catalog and len(set(vals))<2:continue
  candidates.append(dict(kind=f'{mode}D',index=index,slot=guard(d,slot,4),descriptor=desc,shape=[nx] if mode==1 else [nx,ny],data=va,values=vals,
   caller=guard(d,q.start(),8),axes=axes,descriptor_guard=guard(d,desc,30 if mode==1 else 40),
   values_guard=guard(d,va,2*nx*ny),consumer_read_guard=guard(d,va,2*nx*ny+(2 if mode==1 else 2*(nx+1))),
   type_word=2,row_stride_bytes=2*nx,read_only=True,factory_only=True))
 return candidates

def inventory(profile):
 d=(ROOT/'images/stock_public_c166'/profile.name).read_bytes();p=crc.params(d);require(p.software==profile.software and not crc.verify(d,p),'CRC/canonical mismatch')
 prior=json.loads((ROOT/'data/re/m73_bosch_checksum/I373DB04.json').read_text())
 original=next(x for x in prior['profiles'] if x['file']==profile.name);require(original['sha256']==sha(d),'factory source differs')
 matches=list(LOOKUP.finditer(d));require(len(matches)==1,'lookup structure not unique');m=matches[0];lookup=m.start();global_=u16(m[2],0);require(u16(m[1],0)==global_+2,'RAM pair differs')
 refaxis=reference('I373DB04',0x6002)
 axishelper=unique(d,call(lookup)+refaxis[4:])
 prefix=call(lookup)+bytes.fromhex('f093f0840846dc19a83448302d08')
 dispatches=[]
 for q in re.finditer(re.escape(prefix),d):
  at=q.start();one=(d[at+29]<<16)|u16(d,at+30);two=(d[at+23]<<16)|u16(d,at+24)
  for family,refone,reftwo in [('late',reference('I373DB04',0x669a),reference('I373DB04',0x6736)),('early',reference('A308DA01',0x2dd08),reference('A308DA01',0x2dd8c))]:
   if d[one:one+len(refone)]==refone and d[two:two+len(reftwo)]==reftwo:
    dispatches.append((at,one,two,family,refone,reftwo))
 require(len(dispatches)==1,'full-body dispatch group ambiguous')
 dispatch,one,two,kind,refone,reftwo=dispatches[0]
 require(kind is not None,'full interpolation bodies different/unknown')
 ip=re.compile(re.escape(bytes.fromhex('e6f4'))+rb'(..)'+re.escape(bytes.fromhex('e6f5'))+rb'(..)'+bytes.fromhex('d7')+rb'[\x10\x30]'+re.escape(bytes.fromhex('0000f6f4'))+re.escape(global_.to_bytes(2,'little'))+re.escape(bytes.fromhex('f6f5'))+re.escape((global_+2).to_bytes(2,'little')),re.S)
 initializers=[]
 for q in ip.finditer(d):
  if b'\xdb\x00' in d[q.end():q.end()+90]:initializers.append((q.start(),u16(q[1],0)|(u16(q[2],0)<<16)))
 require(len(initializers)==1,'selected initializer ambiguous');init,base=initializers[0]
 # Accept only a complete initializer ending in RETS and no hidden bytes.
 end=d.find(b'\xdb\x00',init+20,init+120);require(end>=0,'initializer return absent');initguard=guard(d,init,end+2-init)
 selected=[]
 candidates=table_candidates(d,p.field,base,axishelper,dispatch)
 for mode in ['1D','2D']:
  choices=[c for c in candidates if c['kind']==mode];require(choices,'no consumer-bound '+mode)
  selected.append(choices[0])
 # Full-body hashes differ across actual relocation layouts. Transfer never
 # erases CALLS or RAM operands from these group keys.
 helpers=dict(lookup=guard(d,lookup,26),dispatch=guard(d,dispatch,40),axis=guard(d,axishelper,len(refaxis)),one=guard(d,one,len(refone)),two=guard(d,two,len(reftwo)))
 group=sha(json.dumps([(k,g['sha256']) for k,g in helpers.items()]+[('initializer',initguard['sha256'])],separators=(',',':')).encode())[:16]
 return dict(file=profile.name,software=p.software,sha256=sha(d),crc_field=p.field,crc_matches=True,
  native_crc_profile=dict(name=p.name,software=p.software,identifier_offset=p.identifier_offset,updater=p.updater,table=p.table,code_sha256=p.code_sha256,protected_sha256=p.protected_sha256),
  crc_stored=crc.stored(d,p).hex(),crc_field_guard=guard(d,p.field,4),tail_guard=guard(d,p.field+4,len(d)-p.field-4),
  family=kind,group=group,lookup=lookup,dispatch=dispatch,axis_helper=axishelper,one=one,two=two,
  initializer=init,base=base,global_=global_,initializer_guard=initguard,helper_guards=helpers,maps=selected,
  hardware_executed=False,write_support=False),d

def native_args(p):
 a,b=p['maps'];x=a['axes'][0];xx,yy=b['axes']
 numbers=[p['initializer'],p['base'],p['global_'],p['lookup'],p['dispatch'],p['axis_helper'],p['one'],p['two'],int(p['family']=='late'),
 a['caller']['addr'],x['caller']['addr'],x['caller']['size'],x['values'],a['shape'][0],x['packed'],a['data'],
 b['caller']['addr'],xx['caller']['addr'],xx['caller']['size'],yy['caller']['addr'],yy['caller']['size'],xx['values'],yy['values'],xx['packed'],yy['packed'],b['data'],*b['shape'],x['mirror_values']]
 return ['native']+[hex(n) for n in numbers]

def probe(p,reuse=False):
 target=OUT/(p['file']+'.txt')
 if not reuse:
  path=ROOT/'images/stock_public_c166'/p['file']
  roots=[p['initializer'],p['lookup'],p['dispatch'],p['axis_helper'],p['one'],p['two']]
  with tempfile.TemporaryDirectory(prefix='opencalib-m73-map-groups-') as project:
   command=[GH,project,'groups','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(ROOT/'tools/ghidra'),'-postScript','VerifyImage.java','589824',p['sha256'],'-postScript','ProbeM73BoschMapGroups.java',*[hex(n) for n in roots],'-postScript','ProbeMoveFlags.java','-postScript','ProbeM73BoschMapGroups.java',*native_args(p)]
   result=subprocess.run(command,capture_output=True,text=True,timeout=180)
  output=result.stdout+result.stderr
  require(result.returncode==0 and 'ERROR' not in output,output[-6000:])
  lines=[line.split('.java> ',1)[1].split(' (GhidraScript)',1)[0] for line in output.splitlines() if '.java> ' in line]
  target.write_text('\n'.join(lines)+'\n')
 else:lines=target.read_text().splitlines()
 require('GROUP_NATIVE_DONE cases=90 exact_initializer_axis_lookup_helpers no_hardware PASS' in lines,'native result missing')
 require('RESULT 42/42 move/PSW cases passed' in lines,'CPU controls missing')
 data=(ROOT/'images/stock_public_c166'/p['file']).read_bytes()
 functions={};active=None
 for line in lines:
  if line.startswith('ROOT '):active=dict(root=int(line.split()[1],16),instructions=[],calls=[],computed=[])
  elif line.startswith('INS '):
   m=re.match(r'INS ([0-9a-f]+) ([0-9a-f]+) (.*)',line);at=int(m[1],16);code=bytes.fromhex(m[2]);require(data[at:at+len(code)]==code,'listing bytes differ')
   active['instructions'].append(dict(addr=at,bytes=m[2],text=m[3]))
  elif line.startswith('CALL '):active['calls'].append(line)
  elif line.startswith('COMPUTED '):active['computed'].append(line)
  elif line.startswith('END '):
   require(not active['computed'] and len(active['instructions'])==int(line.split()[2]),'CFG incomplete')
   rows=sorted(active['instructions'],key=lambda x:x['addr']);start=rows[0]['addr'];end=rows[-1]['addr']+len(bytes.fromhex(rows[-1]['bytes']))
   require(sum(len(bytes.fromhex(row['bytes'])) for row in rows)==end-start,'noncontiguous CFG')
   active['fullbody_guard']=guard(data,start,end-start);functions[hex(active['root'])]=active;active=None
 require(active is None and len(functions)==6,'full helper bodies missing')
 for name,root in [('lookup',p['lookup']),('dispatch',p['dispatch']),('axis',p['axis_helper']),('one',p['one']),('two',p['two'])]:
  require(functions[hex(root)]['fullbody_guard']==p['helper_guards'][name],'static helper extent differs from full CFG')
 require(functions[hex(p['initializer'])]['fullbody_guard']==p['initializer_guard'],'initializer full CFG differs')
 return dict(file=p['file'],group=p['group'],native_cases=90,cpu_controls=42,inventory_sha256=sha(target.read_bytes()),functions=functions,hardware_executed=False)

def source_control(p,reuse=False):
 target=OUT/(p['file']+'.control.txt')
 if not reuse or not target.exists():
  path=ROOT/'images/stock_public_c166'/p['file'];arguments=native_args(p);arguments[0]='source-control'
  with tempfile.TemporaryDirectory(prefix='opencalib-m73-axis-source-') as project:
   command=[GH,project,'control','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(ROOT/'tools/ghidra'),'-postScript','VerifyImage.java','589824',p['sha256'],'-postScript','ProbeM73BoschMapGroups.java',*arguments]
   result=subprocess.run(command,capture_output=True,text=True,timeout=180)
  output=result.stdout+result.stderr
  require(result.returncode==0 and 'ERROR' not in output,output[-5000:])
  lines=[line.split('.java> ',1)[1].split(' (GhidraScript)',1)[0] for line in output.splitlines() if '.java> ' in line]
  target.write_text('\n'.join(lines)+'\n')
 lines=target.read_text().splitlines()
 require('GROUP_AXIS_SOURCE_CONTROL cases=2 mirror_change_no_effect inline_change_changes_packed PASS' in lines,'source discrimination proof missing')
 return dict(cases=2,inventory_sha256=sha(target.read_bytes()),scope='RAM-only ROM overlays; factory BIN unchanged')

def main():
 parser=argparse.ArgumentParser();parser.add_argument('--inventory-only',action='store_true');parser.add_argument('--reuse',action='store_true');parser.add_argument('--nearest-only',action='store_true');args=parser.parse_args();OUT.mkdir(parents=True,exist_ok=True)
 profiles=[]
 for p in crc.PROFILES:
  item,_=inventory(p);profiles.append(item);print(p.name,item['group'],item['family'],[hex(m['descriptor']) for m in item['maps']],flush=True)
 groups={}
 for p in profiles:groups.setdefault(p['group'],[]).append(p['file'])
 (OUT/'inventory.json').write_text(json.dumps(dict(profiles=profiles,groups=groups,read_only=True,factory_only=True),indent=2)+'\n')
 if args.inventory_only:return
 wanted=['I373DB03.bin','A308DA02.bin']
 if not args.nearest_only:
  covered={next(p['group'] for p in profiles if p['file']==name) for name in wanted}
  for group,files in groups.items():
   if group not in covered:wanted.append(files[0]);covered.add(group)
 evidence=[]
 for name in wanted:
  p=next(p for p in profiles if p['file']==name);e=probe(p,args.reuse and (OUT/(p['file']+'.txt')).exists());e['axis_source_control']=source_control(p,args.reuse);evidence.append(e);print('NATIVE',name,90,flush=True)
 variants={}
 for p in profiles:variants.setdefault(p['software'],[]).append(dict(file=p['file'],sha256=p['sha256'],group=p['group']))
 manifest=dict(schema_version=1,profiles=profiles,groups=groups,native=evidence,canonical_variants=variants,
  variant_selection='canonical software plus exact whole-image SHA256; filename alone forbidden',
  default_reference_files={sw:next(item['file'] for item in items if item['file']==sw+'.bin') for sw,items in variants.items()},
  duplicate_contract='26 canonical catalogue containers, 30 independently guarded factory snapshots; extra snapshots require exact hash selector, never overwrite default',
  duplicate_canonical_ids={sw:items for sw,items in variants.items() if len(items)>1},
  strict_factory_only=True,read_only=True,hardware_executed=False)
 if not args.nearest_only:
  for p in profiles:
   e=next(e for e in evidence if e['group']==p['group']);p['native_representative']=e['file'];p['transfer']='own native' if p['file']==e['file'] else 'exact complete helper+initializer bytes; own guarded operands/data'
   own=(ROOT/'images/stock_public_c166'/p['file']).read_bytes();rep=(ROOT/'images/stock_public_c166'/e['file']).read_bytes()
   for g in [p['initializer_guard'],*p['helper_guards'].values()]:require(own[g['addr']:g['addr']+g['size']]==rep[g['addr']:g['addr']+g['size']],'transfer full body differs')
 (OUT/('nearest.json' if args.nearest_only else 'manifest.json')).write_text(json.dumps(manifest,indent=2)+'\n')
 print('DONE',len(profiles),'files',len(groups),'groups',len(evidence),'native representatives')
if __name__=='__main__':main()
