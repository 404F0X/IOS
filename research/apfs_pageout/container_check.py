"""New container path only; the preceding seven checks are never executed."""
import ast,pathlib
setup=pathlib.Path(__file__).with_name('check.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
 if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='results' for t in node.targets):break
 nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':engine-definitions-only','exec'))
retained=json.loads(pathlib.Path('runs/apfs-pageout/staged-state.json').read_text())
CONTAINER,DEVICE,NXSB,CREATE,GEOMETRY,PARENT,DEVREQ,DEVVNODE=0x200000,0x204000,0x208000,0x20c000,0x210000,0x214000,0x218000,0x21c000

def continue_fixture():
 b,a,f=fixture();r=retained['frame']
 b.regions={int(k,16):bytearray.fromhex(v) for k,v in retained['memory'].items()}
 b.image.overlay={int(k,16):v for k,v in retained['image_overlay'].items()}
 a.pac.tokens={(k,m,t):p for k,m,t,p in retained['software_pac_tokens']};a.registers=dict(retained['architecture_registers'])
 for j,v in enumerate(r['x']):f.x[j]=v
 for j,v in enumerate(r['q']):f.q[j][:]=bytes.fromhex(v)
 f.sp=r['sp'];f.pc=r['pc'];f.nzcv=r['nzcv']
 # New type1 container allocation: descriptor-backed size0x4a8, source raw bytes.
 b.declare(CONTAINER,bytes([0xa5])*0x4a8)
 b.reserve_output(DEVICE,0x568);b.reserve_output(NXSB,0x1000)
 for base,size in ((CREATE,0x100),(GEOMETRY,0x50),(PARENT,0x200),(DEVREQ,0x20)):b.declare(base,bytes(size))
 b.reserve_output(DEVVNODE,0x100)
 # Explicit create-request inputs, no extent mappings or I/O results.
 put(b,CREATE+4,0x1000,4);b.write_backing(CREATE+8,bytes(range(1,17)));put(b,CREATE+0x20,0x100000)
 put(b,GEOMETRY,0x200,4);put(b,GEOMETRY+0x18,DEVICE)
 put(b,DEVREQ,DEVVNODE)
 a.registers['dczva_bytes']=64
 f.pc=B+0x7fc0c00;f.sp=0x31000;f.x[0]=CONTAINER
 f.x[1]=int.from_bytes(raw[0xf66abc:0xf66ac0],'little') # descriptor type1 size+c
 assert f.x[1]==0x4a8
 f.x[30]=RETURN
 return b,a,f

def phase(label,n,o,end):
 row=compare(label,n,o,end)
 assert n[0].uninitialized==o[0].uninitialized,('definedness',label)
 row['undefined_byte_sets_equal']=True
 return row

results=[];n=continue_fixture();o=continue_fixture()
results.append(phase('container-object-zero',n,o,RETURN))
for b,a,f in (n,o):
 f.pc=B+0xa7f5588;f.x[27]=CONTAINER;f.x[19]=PARENT;f.x[28]=NXSB
 f.x[21]=0x4a8;f.x[23]=0x1000;f.x[26]=0;put(b,f.sp+0x60,0,4)
results.append(phase('container-object-publish',n,o,B+0xa7f55b8))
assert val(n[0],CONTAINER+0x38)==NXSB
for b,a,f in (n,o):f.pc=B+0xa76d540;f.x[0]=NXSB;f.x[2]=CREATE;f.x[30]=RETURN
results.append(phase('nxsb-header-producer',n,o,RETURN))
assert n[2].pc==RETURN
assert val(n[0],NXSB+0x20,4)==0x4253584e and val(n[0],NXSB+0x24,4)==0x1000
for b,a,f in (n,o):f.pc=B+0xa76d300;f.x[0]=CONTAINER;f.x[1]=GEOMETRY;f.x[30]=RETURN
results.append(phase('container-geometry-producer',n,o,B+0xa76d3bc))
assert n[2].pc==B+0xa76d3bc
assert val(n[0],CONTAINER+0xc0)==NXSB and val(n[0],CONTAINER+0xc8)==DEVICE
assert [val(n[0],CONTAINER+x,4) for x in (0x140,0x144,0x148)]==[0x200,8,1]
for b,a,f in (n,o):
 f.pc=B+0xa781064;f.x[26]=VOLUME;put(b,f.sp+0x60,CONTAINER)
results.append(phase('volume-container-real-binding',n,o,B+0xa781070))
assert val(n[0],VOLUME+0xd0)==CONTAINER
# Continue the retained blockmap Frame. Recompute only the five non-mutating
# geometry-address loads/select before its previous failed dereference.
for b,a,f in (n,o):
 r=retained['frame']
 for j,v in enumerate(r['x']):f.x[j]=v
 for j,v in enumerate(r['q']):f.q[j][:]=bytes.fromhex(v)
 f.sp=r['sp'];f.pc=B+0xa739954;f.nzcv=r['nzcv']
results.append(phase('blockmap-consumes-produced-container',n,o,RETURN))
assert n[2].pc==B+0xa73996c and n[2].detail==DEVICE+0x4f4
# The selected device pointer is now actual constructor output, not host patched.
assert n[2].x[8]==DEVICE
# The real default provider for this exact missing device field invokes
# DKIOCGETBLOCKSIZE; its result remains unavailable.
for b,a,f in (n,o):
 f.pc=B+0xa6fa738;f.sp=0x31000;f.x[19]=DEVICE;f.x[21]=DEVREQ
 # Import target's default table first callback through chained-fixup identity.
 word=int.from_bytes(raw[0xf60ff0:0xf60ff8],'little')
 assert (word&0xffffffff)+0x7004000==0xa6fa598
 put(b,B+0x7f64ff0,a.pac.sign(B+0xa6fa598,0x307a,'ia'))
results.append(phase('device-blocksize-real-query',n,o,RETURN))
# Save new continuation without claiming an ioctl/sector result.
for name,state in (('continued-container-state',n),):
 b,a,f=state
 dump(name,b,a,f)
 path=OUT/(name+'.json');record=json.loads(path.read_text());record['uninitialized']=sorted(b.uninitialized);path.write_text(json.dumps(record,indent=2))
report=dict(checks=results,retained_input='runs/apfs-pageout/staged-state.json',preceding_seven_checks_reused=True,
 container=hex(CONTAINER),device=hex(DEVICE),nxsb=hex(NXSB),
 produced=dict(volume_container=hex(val(n[0],VOLUME+0xd0)),container_device=hex(val(n[0],CONTAINER+0xc8)),
 blocksize=val(n[0],NXSB+0x24,4),unit=val(n[0],CONTAINER+0x140,4),blocks_per_unit=val(n[0],CONTAINER+0x144,4)),
 explicit_inputs='new filesystem create request: blocksize4096, count0x100000, UUID01..10; geometry request unit512; existing parent identity and backing device vnode handle, whose bytes remain undefined',
 boundary=dict(pc=hex(n[2].pc),error=n[2].error,detail=hex(n[2].detail)),
 no_extent_or_io_result_supplied=True)
(OUT/'checks.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
