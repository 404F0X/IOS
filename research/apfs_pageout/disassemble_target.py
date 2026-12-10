import sys,struct,bisect
sys.path.insert(0,'research/vm_upl_target')
from inputs import *
o=32
for _ in range(struct.unpack_from('<I',raw,16)[0]):
 c,n=struct.unpack_from('<II',raw,o)
 if c==0x19:segments.append(struct.unpack_from('<16sQQQQ',raw,o+8))
 if c==0x26:ofs=struct.unpack_from('<II',raw,o+8)
 o+=n
from capstone import *
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
for addr in __import__('os').environ.get('APFS_ADDRS','a74492c').split(','):
 a=B+int(addr,16)
 if a<B+0xa000000:start,end=bounds(a)
 else:start,end=a,a+0x500
 print('BOUNDS',hex(a),hex(start),hex(end))
 for i in cs.disasm(read(start,end-start),start):print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
