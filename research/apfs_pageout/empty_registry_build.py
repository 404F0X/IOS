"""Real empty IOMedia minor registry and natural EBADF successor."""
import ast,pathlib
setup=pathlib.Path(__file__).with_name('build.py');nodes=[]
for n in ast.parse(setup.read_text()).body:
 if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='prior' for t in n.targets):break
 nodes.append(n)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':translator-setup','exec'))
# Target printf has signed pre/post-index loads; preserve the base writeback
# after the strict load, exactly as the regular unsigned load translator does.
translate=translate.replace('assert not i.writeback', 'pass # handled signed-load writeback below')
# Use the AST-derived source line itself, avoiding changes to unrelated loads.
line=next(v for v in translate.splitlines() if "(int{width*8}_t)load" in v)
indent=line[:len(line)-len(line.lstrip())]
extra="\n"+indent+"if i.writeback:\n"+indent+"    base=i.reg_name(i.operands[1].mem.base);delta=i.operands[2].imm if len(i.operands)>2 else i.operands[1].mem.disp\n"+indent+"    code+=ns['target'](base,f'({ns[\"reg\"](base)}+({delta}LL))')"
translate=translate.replace(line,line+extra)
translate=translate.replace("elif i.mnemonic in ('ldrsh','ldrsb'):","""elif i.mnemonic in ('sxtb','sxth'):
                    width=8 if i.mnemonic=='sxtb' else 16
                    code=ns['target'](i.reg_name(i.operands[0].reg),f'(int64_t)(int{width}_t)({ns["val"](i,i.operands[1])})')
                elif i.mnemonic=='sdiv':
                    assert i.reg_name(i.operands[0].reg).startswith('x')
                    code=f'a={ns["val"](i,i.operands[1])};b={ns["val"](i,i.operands[2])};'+ns['target'](i.reg_name(i.operands[0].reg),'!b?0:(a==0x8000000000000000ULL&&b==~0ULL)?a:(uint64_t)((int64_t)a/(int64_t)b)')
                elif i.mnemonic in ('ldrsh','ldrsb'):""")
retained_root=pathlib.Path('runs/apfs-spec-device')
old=json.loads((retained_root/'source-receipt.json').read_text());existing={}
for line in (retained_root/'lifted.inc').read_text().splitlines():
 m=re.match(r'case (0x[0-9a-f]+)ULL:',line)
 if m:existing[int(m[1],16)]=line
prior_pcs=set(existing);emitted=set(existing);cases=[];unsupported=[];calls=set();receipts=[]
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
spans=[('iomedia_minor_registry_constructor',B+0xa15fec8,B+0xa15fef8),
 ('apfs_device_allocator_entry',B+0xa6fa650,B+0xa6fa6b8),
 ('unconfigured_video_console_prefix',B+0x812e974,B+0x812e9d4),
 ('apfs_printf',B+0xa737ec4,B+0xa737ef0)]
for addr in (0x85eccdc,0x8027108,0x81d0db0,0x80374a4,0x85cc6e8,0x85cbe54,0x8036178,0x812df04,0x812e540,0x8037294,0x803730c,0x849786c,0x84971a4,0x8497908,0x802f5d0,0x849531c,0x812e7c4):spans.append(('xnu_'+hex(addr),*bounds(B+addr)))
for name,va,end in spans:
 data=read(va,end-va);off=0;decoded=list(cs.disasm(data,va));words=[]
 assert len(decoded)*4==len(data),name
 for i in decoded:existing.pop(i.address,None);emitted.discard(i.address)
 try:exec(compile(translate,str(D/'build.py')+':translator','exec'))
 except Exception:
  print('TRANSLATION',name,hex(i.address),i.mnemonic,i.op_str,flush=True);raise
 receipts.append(dict(name=name,entry=hex(va),end=hex(end),words=words))
assert not unsupported,unsupported
(OUT/'lifted.inc').write_text('\n'.join(cases+list(existing.values())))
replaced={int(w[0],16) for f in receipts for w in f['words']}
retained=[w for f in old['functions'] for w in f['words'] if int(w[0],16) not in replaced]
(OUT/'source-receipt.json').write_text(json.dumps(dict(functions=receipts+[dict(name='retained',words=retained)]),indent=2))
(OUT/'target.asm').write_text('\n\n'.join('\n'.join(' '.join(w) for w in f['words']) for f in receipts))
for name in ('map.c','map.h'):(OUT/name).write_bytes((retained_root/name).read_bytes())
r=subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(OUT/'map.so'),str(OUT/'map.c')],capture_output=True,text=True,timeout=60)
report=dict(added_words=len(replaced-prior_pcs),scope_words=len(replaced),compile=r.returncode,stderr=r.stderr,reused=str(retained_root))
(OUT/'build-result.json').write_text(json.dumps(report,indent=2));print(json.dumps(report));assert r.returncode==0







r=subprocess.run(["cc","-shared","-fPIC","-O1","-o",str(OUT/"empty_registry.so"),str(pathlib.Path(__file__).with_name("empty_registry_readable.c"))],capture_output=True,text=True,timeout=30)
assert r.returncode==0,r.stderr
