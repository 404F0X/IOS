"""Lift the complete APFS pageout operation and its next XNU I/O callers."""
import argparse,ast,hashlib,json,pathlib,re,subprocess,sys,textwrap
base_parser=argparse.ArgumentParser(add_help=False,allow_abbrev=False)
base_parser.add_argument('--base-map',type=pathlib.Path,help='retained cumulative lifted.inc')
base_parser.add_argument('--base-receipt',type=pathlib.Path,help='matching retained source-receipt.json')
base_options,remaining=base_parser.parse_known_args()
if (base_options.base_map is None)!=(base_options.base_receipt is None):
 base_parser.error('--base-map and --base-receipt must be supplied together')
sys.argv=[sys.argv[0],*remaining]
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'vm_upl_target'))
from inputs import *
from capstone import *
from capstone.arm64 import *
D=P/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
# Kernel has LC_FUNCTION_STARTS; APFS explicitly bounded by next entry PACIBSP.
outer=32
for _ in range(struct.unpack_from('<I',raw,16)[0]):
 c,n=struct.unpack_from('<II',raw,outer)
 if c==0x19:segments.append(struct.unpack_from('<16sQQQQ',raw,outer+8))
 outer+=n
lift=P/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
pure=lift.read_text().replace('elif o.ext==ARM64_EXT_UXTB:',"elif o.ext==ARM64_EXT_UXTH:v=f'(uint64_t)(uint16_t)({v})'\n elif o.ext==ARM64_EXT_UXTB:")
ns=dict(globals())
exec(compile(ast.Module(body=[n for n in ast.parse(pure).body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
source=(D/'build.py').read_text()
loop=next(n for n in ast.walk(ast.parse(source)) if isinstance(n,ast.For) and isinstance(n.target,ast.Name) and n.target.id=='i' and isinstance(n.iter,ast.Name) and n.iter.id=='decoded')
translate=textwrap.dedent(ast.get_source_segment(source,loop)).replace("assert raw[off+i.address-va:off+i.address-va+4] == i.bytes", "assert read(i.address,4) == i.bytes").replace("i.mnemonic=='ldset'","i.mnemonic in ('ldset','ldseth')").replace("width=4 if i.op_str.startswith('w') else 8","width=2 if i.mnemonic=='ldseth' else 4 if i.op_str.startswith('w') else 8")
prior=pathlib.Path('runs/vm-upl-pageout')
# Preserve established executable maps without running any established checks.
allwords={};cases=[];receipts=[];existing={}
profile='retained-cumulative-foundation' if base_options.base_map is not None else 'established-r77-and-vm-pageout'
base_pairs=[(base_options.base_receipt.resolve(),base_options.base_map.resolve())] if base_options.base_map is not None else [(root/'source-receipt.json',root/'lifted.inc') for root in (D,prior)]
base_inputs=[]
for receipt_path,map_path in base_pairs:
 for fn in json.loads(receipt_path.read_text())['functions']:
  for word in fn['words']:allwords[int(word[0],16)]=word
 for line in map_path.read_text().splitlines():
  m=re.match(r'case (0x[0-9a-f]+)ULL:',line)
  if m:existing[int(m[1],16)]=line
 base_inputs.append(dict(receipt=str(receipt_path),map=str(map_path),
  receipt_sha256=hashlib.sha256(receipt_path.read_bytes()).hexdigest(),
  map_sha256=hashlib.sha256(map_path.read_bytes()).hexdigest()))
bound_base=set()
if profile=='retained-cumulative-foundation':
 assert set(existing)==set(allwords),'retained map/receipt PC sets differ'
 for pc,word in allwords.items():
  assert read(pc,4).hex()==word[1],hex(pc)
 bound_base=set(allwords)
prior_pcs=set(existing)
emitted=set(existing);unsupported=[];calls=set();cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
spans=[('apfs_vnop_pageout_complete',B+0xa74492c,B+0xa7451a0),
 ('apfs_fsnode_zero_and_lock_constructor_prefix',B+0xa708e0c,B+0xa708eec),
 ('apfs_volume_lock_constructor_slice',B+0xa7cbcd0,B+0xa7cbd94),
 ('apfs_volume_gate',B+0xa79c710,B+0xa79c7b8),
 ('apfs_volume_optional_gate',B+0xa79c508,B+0xa79c5b4),
 ('apfs_xfield_type8',B+0xa7ac278,B+0xa7ac2d4),
 ('apfs_get_filesize',B+0xa73cf88,B+0xa73d080)]
for addr in (0x81d0fb0,0x81cff4c,0x81cff58,0x81d10b0,0x81d1134,0x81d1104,
 0x802d334,0x802bbfc,0x7fc0c00,0x818ddc8,0x818ddf0,0x818df98):
 spans.append(('xnu_'+hex(addr),*bounds(B+addr)))
for name,va,end in spans:
 data=read(va,end-va);off=0;decoded=list(cs.disasm(data,va));words=[]
 assert len(decoded)*4==len(data),(name,len(decoded),len(data))
 # Remove the selected old coverage to replace with the same full body.
 for i in decoded:emitted.discard(i.address);existing.pop(i.address,None)
 exec(compile(translate,str(D/'build.py')+':translator','exec'))
 receipts.append(dict(name=name,entry=hex(va),end=hex(end),words=words))
assert not unsupported,unsupported
for pc,line in existing.items():cases.append(line)
(OUT/'lifted.inc').write_text('\n'.join(cases))
# Full receipt allows the independent original-word runner to execute every case.
known={int(w[0],16):w for f in receipts for w in f['words']}
for pc in existing:
 w=allwords[pc]
 if w is None:w=[hex(pc),read(pc,4).hex(),'retained','']
 if pc not in bound_base:assert read(pc,4).hex()==w[1],hex(pc)
 known[pc]=w
retained=[w for pc,w in sorted(known.items()) if pc in existing]
(OUT/'source-receipt.json').write_text(json.dumps(dict(functions=receipts+[dict(name='retained_maps',words=retained)],unsupported=[],profile=profile,base_inputs=base_inputs,bound_base_words=len(bound_base)),indent=2))
(OUT/'target.asm').write_text('\n\n'.join('\n'.join(' '.join(w) for w in f['words']) for f in receipts))
for name in ('map.c','map.h'):(OUT/name).write_bytes((D/name).read_bytes())
subprocess.run(['cc','-shared','-fPIC','-O1','-o',str(OUT/'prefix.so'),str(pathlib.Path(__file__).with_name('pageout_prefix.c'))],check=True,timeout=30)
r=subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(OUT/'map.so'),str(OUT/'map.c')],capture_output=True,text=True,timeout=60)
report=dict(profile=profile,base_inputs=base_inputs,bound_base_words=len(bound_base),added_words=sum(pc not in prior_pcs for pc in known),scope_words=sum(len(f['words']) for f in receipts),retained_words=len(retained),compile=r.returncode,stderr=r.stderr)
(OUT/'build-result.json').write_text(json.dumps(report,indent=2));print(json.dumps(report));assert r.returncode==0
