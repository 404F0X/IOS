"""Bounded original APFS data-field writer/call search; no guest execution."""
import os,sys,pathlib
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'vm_upl_target'))
from inputs import *
from capstone import *
from capstone.arm64 import *
# APFS executable fileset extent from immutable LC_SEGMENT_64.
o=0x951720+32
for _ in range(struct.unpack_from('<I',raw,0x951720+16)[0]):
 c,n=struct.unpack_from('<II',raw,o)
 if c==0x19:
  s=struct.unpack_from('<16sQQQQ',raw,o+8)
  if s[0].rstrip(b'\0')==b'__TEXT_EXEC':segment=s;segments.append(s)
 o+=n
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True;cs.skipdata=True
wanted={int(v,16) for v in os.environ.get('FIELDS','d0,c8,140,144,4f4').split(',')}
for i in cs.disasm(raw[segment[3]:segment[3]+segment[4]],segment[1]):
 if i.id==0:continue
 if i.mnemonic not in ('str','stur','stp'):continue
 if any(o.type==ARM64_OP_MEM and o.mem.disp in wanted for o in i.operands):print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
