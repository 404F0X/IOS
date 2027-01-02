"""Named TXM target algorithms; analysis API, NOT native ABI/auth admission.
Memory/atomic/PAC/call services must raise Unsupported before missing effects.
Already committed effects remain. No finally rollback or implicit counter reset.
"""
B=0xfffffff017000000;COUNTER=B+0x5cc10;DIGEST=COUNTER+1;MASK=(1<<64)-1
class Unsupported(Exception):pass
def fatal(s,pc,code,fallthrough):
 s.call(B+pc,B+0x20bdc,(code,0))
 raise Unsupported(('diagnostic returned; full live-state fallthrough',hex(B+fallthrough)))
def compare20(s,p):
 # Actual24b68 BTI/B->23250: for20B compares first16 then last16 at+4.
 s.pac('compare-enter',B+0x23250)
 for off in (0,4):
  a=s.read(B+(0x23270 if off==0 else 0x23298),DIGEST+off,16)
  b=s.read(B+(0x23274 if off==0 else 0x2329c),p+off,16)
  if a!=b:
   s.read(B+0x232b8,B+0x23240,16) # actual index-vector literal access
   j=next(i for i in range(16) if a[i]!=b[i])
   x=s.read(B+0x232cc,DIGEST+off+j,1)[0];y=s.read(B+0x232d0,p+off+j,1)[0]
   s.pac('compare-return',B+0x232d8);return x-y
 s.pac('compare-return',B+0x232b4);return 0
def callback_1c950(s,p):
 s.pac('callback-enter',B+0x1c950)
 old=s.read(B+0x1c968,COUNTER,1)[0]
 if old>0xfd:return fatal(s,0x1c9f4,0x36,0x1c9f8)
 while True:
  seen=s.atomic('CASAB',B+0x1c984,COUNTER,old,(old+1)&255)
  if seen==old:break
  old=seen
  if seen>=0xfe:return fatal(s,0x1c9f4,0x36,0x1c9f8)
 result=compare20(s,p)
 count=s.read(B+0x1c9b4,COUNTER,1)[0]
 if ((count-1)&0xffffffff)>=0xfe:return fatal(s,0x1c9f4,0x38,0x1c9f8)
 s.atomic('LDADDLB',B+0x1c9d4,COUNTER,255,None)
 s.pac('callback-return',B+0x1c9e0);return int(result==0)
def publish_digest_1c884(s,p):
 s.pac('writer-enter',B+0x1c884)
 if p==0:return fatal(s,0x1c94c,0x40,0x1c950)
 if p>=((1<<64)-20):return fatal(s,0x1c94c,0x42,0x1c950)
 ready=s.read(B+0x1c8ac,B+0x10688,1)[0]
 if not ready:
  gate=s.call(B+0x1c8c4,B+0x1a6dc,(0,B+0x82ce,0))
  if gate&0xffffffff==0:
   s.pac('writer-return',B+0x1c920);return 14
 if s.atomic('CASAB',B+0x1c8e0,COUNTER,0,255)!=0:return fatal(s,0x1c94c,0x36,0x1c950)
 first=s.read(B+0x1c8ec,p,16);last=s.read(B+0x1c8f0,p+16,4)
 s.write(B+0x1c8f8,DIGEST+16,last);s.write(B+0x1c8fc,DIGEST,first)
 if s.read(B+0x1c900,COUNTER,1)[0]!=255:return fatal(s,0x1c94c,0x38,0x1c950)
 s.atomic('STLRB',B+0x1c914,COUNTER,0,None)
 s.pac('writer-return',B+0x1c920);return 0
def production_admission():
 raise Unsupported('requires actual public21ee0 input provenance, boot gate, approved PA/PAC/atomic authority and issued caller state; no synthetic_callback admission')
