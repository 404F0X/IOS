"""Resource-free ABI, software PAC and strict byte loader for R77.

No fixture, allocator resources or guest entry is installed by this module.
"""
import ctypes as C
import hashlib
import struct

U=C.c_uint64
class Frame(C.Structure):
    _fields_=[('x',U*31),('sp',U),('pc',U),('nzcv',U),('error',U),('detail',U),('q',(C.c_ubyte*16)*32)]
class Env(C.Structure):
    _fields_=[(n,C.c_void_p) for n in ('ctx','read','write','arch_read','event','atomic_observe')]
assert C.sizeof(Frame)==800 and C.sizeof(Env)==48

class SoftwarePAC:
    def __init__(self,keys):
        assert set(keys)=={'ia','ib','da','db'}
        self.keys=dict(keys);self.tokens={}
    def sign(self,pointer,modifier,key):
        secret=self.keys[key]
        token=int.from_bytes(hashlib.sha256(secret+struct.pack('<QQ',pointer,modifier)+key.encode()).digest()[:8],'little')
        identity=(key,modifier,token)
        assert identity not in self.tokens or self.tokens[identity]==pointer
        self.tokens[identity]=pointer
        return token
    def auth(self,token,modifier,key):
        return self.tokens[key,modifier,token]
    def return_auth(self,frame,key):
        destination=self.auth(frame.x[30],frame.sp,key)
        frame.pc=destination
    def aut_sp(self,frame,key):
        frame.x[30]=self.auth(frame.x[30],frame.sp,key)

class StrictImage:
    def __init__(self,raw,header_offset,fixups,pac):
        self.raw=raw;self.fixups=fixups;self.pac=pac;self.segments=[];self.overlay={}
        self.fixup_bytes={a+j:a for a in fixups for j in range(8)}
        assert struct.unpack_from('<I',raw,header_offset)[0]==0xfeedfacf
        pos=header_offset+32
        for _ in range(struct.unpack_from('<I',raw,header_offset+16)[0]):
            command,size=struct.unpack_from('<II',raw,pos)
            assert size>=8
            if command==0x19:
                name,va,vm,file,filesize=struct.unpack_from('<16sQQQQ',raw,pos+8)
                assert filesize<=vm and file+filesize<=len(raw)
                self.segments.append((va,vm,file,filesize,name))
            pos+=size
    def raw_byte(self,address):
        matches=[s for s in self.segments if s[0]<=address<s[0]+s[1]]
        if len(matches)!=1:raise KeyError(('segment',hex(address)))
        va,vm,file,filesize,name=matches[0];offset=address-va
        return self.raw[file+offset] if offset<filesize else 0
    def read(self,address,width):
        result=bytearray(self.overlay.get(a,self.raw_byte(a)) for a in range(address,address+width))
        for field in {self.fixup_bytes[a] for a in range(address,address+width) if a in self.fixup_bytes}:
            record=self.fixups[field]
            if field<address+width and address<field+8:
                original=bytes(self.raw_byte(a) for a in range(field,field+8))
                assert int.from_bytes(original,'little')==record['raw']
                target=record['target']
                if record['auth']:
                    modifier=(field&0xffffffffffff)|(record['diversity']<<48) if record['addrdiv'] else record['diversity']
                    target=self.pac.sign(target,modifier,('ia','ib','da','db')[record['key']])
                encoded=target.to_bytes(8,'little')
                for a in range(max(field,address),min(field+8,address+width)):
                    if a not in self.overlay:result[a-address]=encoded[a-field]
        return bytes(result)
    def write(self,address,data):
        # Availability validated for every byte before any write commits.
        for a in range(address,address+len(data)):self.raw_byte(a)
        self.overlay.update(zip(range(address,address+len(data)),data))
