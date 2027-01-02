"""Read-only membership checks for this kernel's format8 chained pointers."""
import struct,source
def members():
 d=source.data;off=32;blob=None
 for _ in range(struct.unpack_from('<I',d,16)[0]):
  cmd,size=struct.unpack_from('<II',d,off)
  if cmd==0x80000034:blob=struct.unpack_from('<II',d,off+8)[0]
  off+=size
 assert blob is not None
 starts=blob+struct.unpack_from('<I',d,blob+4)[0];count=struct.unpack_from('<I',d,starts)[0];found={}
 for seg in range(count):
  rel=struct.unpack_from('<I',d,starts+4+seg*4)[0]
  if not rel:continue
  info=starts+rel;size,page,fmt,segoff,maxptr,n=struct.unpack_from('<IHHQIH',d,info)
  if fmt!=8:continue
  for p in range(n):
   first=struct.unpack_from('<H',d,info+22+p*2)[0]
   if first==0xffff:continue
   assert not first&0x8000,'multi-start page requires explicit implementation'
   va=0xfffffe0007004000+segoff+p*page+first
   while True:
    word=int.from_bytes(source.read(va,8),'little');assert (word>>30)&3==0
    found[va]={'raw':word,'target':0xfffffe0007004000+(word&0x3fffffff),'auth':word>>63,'key':(word>>49)&3,'diversity':(word>>32)&65535,'addrdiv':(word>>48)&1}
    nxt=(word>>51)&4095
    if not nxt:break
    va+=nxt*4
 return found
MEMBERS=members()
def pointer(va):return MEMBERS[va]
