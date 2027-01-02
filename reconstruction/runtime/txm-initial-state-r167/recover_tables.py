import pathlib,struct,hashlib,capstone,json
p=pathlib.Path('research_artifacts/apple-m4-ipados-17.6.1-20261202');w=p/'reconstruction/runtime/txm-initial-state-r167';w.mkdir(exist_ok=False);b=(p/'firmware/txm.iphoneos.release.im4p.payload').read_bytes();assert hashlib.sha256(b).hexdigest()=='2786df4d8bde360afb47b0551cf3fb9074996f2d490f859260912b03b86f2edd'
segs=[];o=32
for _ in range(struct.unpack_from('<I',b,16)[0]):
 cmd,n=struct.unpack_from('<II',b,o)
 if cmd==0x19:segs.append(struct.unpack_from('<QQQQ',b,o+24))
 o+=n
def raw(va,n):
 s=next(s for s in segs if s[0]<=va and va+n<=s[0]+s[3]);off=s[2]+va-s[0];return b[off:off+n],off
md=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_LITTLE_ENDIAN);lines=[]
for lo,hi in [(0x1b214,0x1b4ec),(0x1c950,0x1ca44),(0x2aa24,0x2ab24)]:
 data,off=raw(0xfffffff017000000+lo,hi-lo);lines.append(f'fileoff={off:x} sha256={hashlib.sha256(data).hexdigest()}');lines.extend(f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in md.disasm(data,0xfffffff017000000+lo))
(w/'raw.txt').write_text('\n'.join(lines)+'\n',encoding='utf-8')
tables={}
for kind,lo in [(1,0x10a98),(2,0x10ad8),(3,0x10b58),(4,0x10b98),(5,0x10b18),(6,0xcdb0)]:
 data,off=raw(0xfffffff017000000+lo,64);tables[str(kind)]={'va':hex(0xfffffff017000000+lo),'file_offset':off,'hex':data.hex(),'sha256':hashlib.sha256(data).hexdigest()}
(w/'tables.json').write_text(json.dumps(tables,indent=2)+'\n',encoding='utf-8');print('\n'.join(lines[:45]));print(json.dumps(tables,indent=2))
