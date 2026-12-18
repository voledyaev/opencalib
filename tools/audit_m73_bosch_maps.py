"""Read-only, two-layout M73 Bosch consumer-bound map research.

Runs exact-root native CFG inventories and bounded indexed interpolation probes.
No writable-region inference and no image changes. Ghidra is not modified.
"""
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

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'data/re/m73_bosch_maps'
sys.path.insert(0, str(ROOT / 'src'))
from opencalib import checksum_m73_crc as crc
GH = '/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless'
SPECS = {
 'I373DB04': dict(base=0x59038, global_=0xe676, init=0x19382, axis_indices=[[2],[0x19,0x1a]],
  roots=[0x5a3a,0x5a6c,0x6bc0,0x669a,0x6736,0x5c6e,0x6002,0x7aa6,0x19382,0x189b8,0x215ba,0x20002,0x8e148,0x8dd24,0x8d20c,0x8c4ca,0x8a554,0x44276],
  maps=[(0x2164c,0x9a,0x603d2,1),(0x2001a,0x641,0x684f2,2)]),
 'A308DA01': dict(base=0x62548, global_=0xe674, init=0x1935e, axis_indices=[[0x14],[0x1a,0x1b]],
  roots=[0x2d3ea,0x2d41c,0x2e1da,0x2dd08,0x2dd8c,0x2d5a6,0x2d7e6,0x2ee80,0x1935e,0x189b8,0x69d6,0x201d2,0x6013c],
  maps=[(0x69fa,0x126,0x6be7e,1),(0x201e6,0x64e,0x7341c,2)])}

def u16(d,a): return struct.unpack_from('<H',d,a)[0]
def ptr(d,a): return u16(d,a) | (u16(d,a+2)<<16)
def guard(d,a,n):
 assert 0<=a<a+n<=len(d)
 return dict(addr=a,size=n,sha256=hashlib.sha256(d[a:a+n]).hexdigest())
def words(d,a,n): return list(struct.unpack_from('<%dH'%n,d,a))
def axis(d,a,n):
 # Concrete typed axis records selected by map descriptor. Runtime cached
 # index/fraction words are separate from their ROM breakpoint arrays.
 count=u16(d,a+28)+1; values=ptr(d,a+34)
 signed=lambda v: v if v<32768 else v-65536
 lower,upper=signed(u16(d,a+20)),signed(u16(d,a+24));step=u16(d,a+16)
 assert step>0 and upper>lower
 lookup=a+u16(d,a+10);lookup_size=(upper-lower-1)//step+1
 assert count==n and values+2*n<=len(d)
 return dict(descriptor=a,count=n,packed_output=ptr(d,a+12),
             secondary_output=ptr(d,a+30),values=values,raw_u16=words(d,values,n),
             descriptor_guard=guard(d,a,38),axis_guard=guard(d,values,2*n),
             lookup_guard=guard(d,lookup,lookup_size),raw_signed16=[signed(v) for v in words(d,values,n)],
             interpretation='raw u16; physical scale and axis-generation dispatch not established')
def descriptors(d,spec):
 out=[]
 for ordinal,(caller,index,p,kind) in enumerate(spec['maps']):
  slot=spec['base']+4*index
  assert ptr(d,slot)==p and u16(d,p+6)==kind
  assert d[caller:caller+2]==b'\xe6\xf8' and u16(d,caller+2)==index
  nx=u16(d,p+14);ny=1 if kind==1 else u16(d,p+16)
  va=ptr(d,p+(26 if kind==1 else 36))
  axes=[axis(d,ptr(d,p+(18 if kind==1 else 20)),nx)]
  if kind==2:axes.append(axis(d,ptr(d,p+24),ny))
  assert va+nx*ny*2<=len(d)
  cached=[ptr(d,p+22)] if kind==1 else [ptr(d,p+28),ptr(d,p+32)]
  assert cached==[a['packed_output'] for a in axes]
  for a,ai in zip(axes,spec['axis_indices'][ordinal]):
   axis_slot=spec['base']+4*ai
   assert ptr(d,axis_slot)==a['descriptor']
   a['table_index']=ai;a['pointer_slot_guard']=guard(d,axis_slot,4)
  call=caller+4;assert d[call]==0xda and ((d[call+1]<<16)|u16(d,call+2))==spec['roots'][2]
  out.append(dict(kind=f'{kind}D',caller_slice=guard(d,caller,8),index=index,
   pointer_slot=guard(d,slot,4),descriptor=p,descriptor_guard=guard(d,p,30 if kind==1 else 40),
   shape=[nx] if kind==1 else [nx,ny],axes=axes,data=va,dtype='raw u16',
   observed_type_word=u16(d,p+4),dispatch_mode=kind,value_width=2,row_stride_bytes=2*nx,axis_input_type='signed16 in tested word-axis path',
   storage_order='x contiguous; offset = 2*(y*nX+x)',values=words(d,va,nx*ny),
   values_guard=guard(d,va,nx*ny*2),
   consumer_read_guard=guard(d,va,nx*ny*2+(2 if kind==1 else 2*(nx+1))),
   unconditional_lookahead_bytes=2 if kind==1 else 2*(nx+1),writable=False,purpose='unknown'))
 return out

def parse(d,records):
 functions={};active=None
 for line in records:
  if line.startswith('ROOT '):active=dict(root=int(line.split()[1],16),instructions=[],calls=[],computed=[])
  elif line.startswith('INS '):
   m=re.match(r'INS ([0-9a-f]+) ([0-9a-f]+) (.*)',line);a=int(m[1],16);b=bytes.fromhex(m[2]);assert d[a:a+len(b)]==b
   active['instructions'].append(dict(addr=a,bytes=m[2],text=m[3]))
  elif line.startswith('CALL '):active['calls'].append(line)
  elif line.startswith('COMPUTED '):active['computed'].append(line)
  elif line.startswith('END '):
   assert len(active['instructions'])==int(line.split()[2])
   # Exact CFG byte guards include all reachable instructions, including
   # noncontiguous blocks; holes are never claimed to be executable.
   rows=sorted(active['instructions'],key=lambda x:x['addr']);ranges=[]
   for row in rows:
    a=row['addr'];n=len(bytes.fromhex(row['bytes']))
    if ranges and ranges[-1][1]==a:ranges[-1][1]=a+n
    else:ranges.append([a,a+n])
   active['cfg_guards']=[guard(d,a,b-a) for a,b in ranges]
   active['cfg_instruction_count']=len(rows)
   active['full_direct_cfg']=not bool(active['computed'])
   active['call_callees_included_only_if_separate_root']=True
   functions[hex(active['root'])]=active;active=None
 assert active is None
 return functions

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--reuse',action='store_true',help='verify saved inventory against current factory bytes');args=ap.parse_args()
 OUT.mkdir(exist_ok=True,parents=True)
 for sw,spec in SPECS.items():
  path=ROOT/'images/stock_public_c166'/f'{sw}.bin';d=path.read_bytes();p=crc.params(d);assert p.software==sw and not crc.verify(d,p)
  reference=json.loads((ROOT/'data/re/m73_bosch_boot'/f'{sw}.json').read_text())
  assert hashlib.sha256(d).hexdigest()==reference['sha256']
  target=OUT/f'{sw}_inventory.txt'
  if not args.reuse:
   with tempfile.TemporaryDirectory(prefix='opencalib-m73-maps-') as project:
    cmd=[GH,project,'maps','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(ROOT/'tools/ghidra'),'-postScript','VerifyImage.java',str(len(d)),hashlib.sha256(d).hexdigest(),'-postScript','ProbeM73BoschMaps.java',*[hex(x) for x in spec['roots']],'-postScript','ProbeMoveFlags.java','-postScript','ProbeM73BoschMaps.java','native-late' if sw=='I373DB04' else 'native-early']
    r=subprocess.run(cmd,capture_output=True,text=True,timeout=300)
   log=r.stdout+r.stderr
   if r.returncode or 'ERROR' in log or 'NATIVE_DONE cases=120' not in log or 'NATIVE_AXIS_MAP_SCOPE_V2 cases=' not in log or 'NATIVE_2D_AXIS_MAP cases=81 ' not in log or '42/42 move/PSW' not in log:raise RuntimeError(log[-9000:])
   records=[x.split('.java> ',1)[1].split(' (GhidraScript)',1)[0] for x in log.splitlines() if '.java> ' in x]
   target.write_text('\n'.join(records)+'\n')
  else:records=target.read_text().splitlines()
  functions=parse(d,records);maps=descriptors(d,spec)
  maps[0]['axis_call_slice']=guard(d,0x44276 if sw=='I373DB04' else 0x69f2,6 if sw=='I373DB04' else 8)
  maps[1]['axis_call_slices']=[guard(d,a,8) for a in ([0x2798c,0x2b766] if sw=='I373DB04' else [0x27f8e,0x2a766])]
  assert any('NATIVE_2D_AXIS_MAP cases=81 ' in line and line.endswith(' PASS') for line in records)
  axis_cases=48 if sw=='I373DB04' else 51
  assert any(f'NATIVE_AXIS_MAP_SCOPE_V2 cases={axis_cases} ' in line and line.endswith(' PASS') for line in records)
  if sw=='I373DB04':functions['0x44276']['entry_basis']='interior caller suffix, not asserted function entry'
  for m in maps:
   for g in [m['consumer_read_guard'],m['values_guard'],m['descriptor_guard'],m['pointer_slot']]+[g for a in m['axes'] for g in [a['axis_guard'],a['descriptor_guard'],a['lookup_guard'],a['pointer_slot_guard']]]:
    assert g['addr']+g['size']<=p.field or g['addr']>=p.field+4
    for f in functions.values():
     for c in f['cfg_guards']:assert g['addr']+g['size']<=c['addr'] or c['addr']+c['size']<=g['addr']
  report=dict(software=sw,sha256=hashlib.sha256(d).hexdigest(),image_size=len(d),
   table_base=spec['base'],table_base_ram=spec['global_'],table_initializer=spec['init'],
   crc=dict(field=p.field,field_guard=guard(d,p.field,4),covered_end_exclusive=p.field+4,ignored_zero_window=[0x8000,0x18000],tail=guard(d,p.field+4,len(d)-p.field-4)),
   functions=functions,maps=maps,native_packed_cases=120,native_axis_map_cases=axis_cases,native_2d_axis_map_cases=81,cpu_control_cases=42,hardware_executed=False,
   write_support=False,scope='explicit CFG roots and two consumer-bound descriptors; not global code/data partition')
  (OUT/f'{sw}.json').write_text(json.dumps(report,indent=2)+'\n')
  print(sw,len(functions),'CFG roots',sum(f['cfg_instruction_count'] for f in functions.values()),'instruction rows',len(maps),'descriptors',flush=True)
if __name__=='__main__':main()
