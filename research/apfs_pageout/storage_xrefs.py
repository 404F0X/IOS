"""Read-only bounded IOStorageFamily data references from original words."""
import os,sys,struct,pathlib
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'vm_upl_target'))
from inputs import *
from capstone import *
from capstone.arm64 import *
o=0x6fa010+32
for j in range(struct.unpack_from('<I',raw,0x6fa010+16)[0]):
 c,n=struct.unpack_from('<II',raw,o)
 if c==0x19:
  s=struct.unpack_from('<16sQQQQ',raw,o+8)
  if s[0].rstrip(b'\0')==b'__TEXT_EXEC':segment=s
 o+=n
wanted={B+int(v,16) for v in os.environ.get('TARGETS','adf6068').split(',')}
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
va,fo,size=segment[1],segment[3],segment[4]
for k in range(0,size,4):
 w=int.from_bytes(raw[fo+k:fo+k+4],'little')
 if w&0x9f000000!=0x90000000:continue
 first=next(cs.disasm(raw[fo+k:fo+k+4],va+k));reg=first.operands[0].reg;page=first.operands[1].imm&((1<<64)-1)
 if not any(v&~4095==page for v in wanted):continue
 for i in cs.disasm(raw[fo+k+4:fo+k+36],va+k+4):
  for op in i.operands:
   if op.type==ARM64_OP_MEM and op.mem.base==reg and page+op.mem.disp in wanted:print(hex(first.address),hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
  if i.mnemonic=='add' and len(i.operands)==3 and i.operands[1].type==ARM64_OP_REG and i.operands[1].reg==reg and i.operands[2].type==ARM64_OP_IMM and page+i.operands[2].imm in wanted:print('ADDRESS',hex(first.address),hex(i.address),i.mnemonic,i.op_str)
