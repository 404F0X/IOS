"""Finite software PA store; alias creation never supplies initial bytes.

SPTM and XNU retain separate register/PAC domains. A bridge can attach their
VA adapters to this object, retaining actual exported pointer values. This
module does not build that bridge, initialize SPTM metadata or activate an MMU.
"""
from dataclasses import dataclass
from threading import RLock

LIMIT=1<<64
API_VERSION='r77-physical-v1'
def end_of(address,width):
    if not isinstance(address,int) or not isinstance(width,int) or address<0 or width<0 or address+width>LIMIT:
        raise ValueError(('invalid interval',address,width))
    return address+width

@dataclass(frozen=True)
class Alias:
    domain:str
    va:int
    pa:int
    length:int
    permissions:str
    memory_type:str
    source:str
    generation:int

class PhysicalStore:
    def __init__(self):
        self.regions={};self.aliases=[];self.availability={};self.provenance=[];self.history=[];self.lock=RLock()
    def reserve(self,pa,width,source,initial=None):
        end=end_of(pa,width)
        if not width or not source:raise ValueError('physical resource needs width/source')
        if any(pa<b+len(data) and b<end for b,data in self.regions.items()):raise ValueError('overlapping PA resource')
        if initial is not None and len(initial)!=width:raise ValueError('initial resource width')
        self.regions[pa]=bytearray(width if initial is None else initial)
        self.availability[pa]=bytearray([int(initial is not None)])*width
        if initial is not None:
            self.provenance.append((pa,end,('initial',source)))
        self.history.append(('reserve',pa,width,source,initial is not None))
    def alias(self,domain,va,pa,width,permissions,source,generation,memory_type='Normal'):
        end=end_of(va,width);end_of(pa,width)
        if not domain or not source or not width or not set(permissions)<=set('rw') or not permissions or not isinstance(generation,int) or generation<0:raise ValueError('alias declaration')
        if memory_type!='Normal':raise ValueError('unsupported alias memory type')
        record=Alias(domain,va,pa,width,permissions,memory_type,source,generation)
        if record in self.aliases:return record
        for old in self.aliases:
            if old.domain!=domain or not (va<old.va+old.length and old.va<end):continue
            if pa-va!=old.pa-old.va or permissions!=old.permissions or generation!=old.generation:
                raise ValueError(('conflicting alias',record,old))
        self.aliases.append(record);self.history.append(('alias',record.__dict__.copy()))
        return record
    def resolve(self,domain,va,permission):
        matches=[a for a in self.aliases if a.domain==domain and a.va<=va<a.va+a.length]
        if not matches:raise KeyError(('alias',domain,hex(va),permission))
        destinations={a.pa+va-a.va for a in matches}
        if len(destinations)!=1:raise AssertionError('ambiguous PA alias')
        if any(permission not in a.permissions for a in matches):raise KeyError(('permission',domain,hex(va),permission))
        return destinations.pop()
    def locate(self,pa):
        for base,data in self.regions.items():
            if base<=pa<base+len(data):return data,pa-base
        raise KeyError(('physical backing',hex(pa)))
    def read(self,domain,va,width,actor):
        end_of(va,width)
        with self.lock:
            result=bytearray();destinations=[]
            try:
                for a in range(va,va+width):
                    pa=self.resolve(domain,a,'r');data,k=self.locate(pa)
                    if not self.availability[pa-k][k]:raise KeyError(('physical uninitialized',hex(pa),domain,hex(a)))
                    result.append(data[k]);destinations.append(pa)
            except KeyError as exc:
                self.history.append(('read-fault',actor,domain,va,width,destinations,bytes(result).hex(),a,exc.args))
                raise
            self.history.append(('read',actor,domain,va,width,destinations,bytes(result).hex()))
            return bytes(result)
    def write(self,domain,va,value,actor):
        value=bytes(value);end_of(va,len(value))
        with self.lock:
            destinations=[]
            try:
                for a in range(va,va+len(value)):
                    pa=self.resolve(domain,a,'w');data,k=self.locate(pa);destinations.append((pa,data,k))
            except KeyError as exc:
                self.history.append(('write-fault',actor,domain,va,len(value),[p for p,_,_ in destinations],a,exc.args))
                raise
            index=len(self.history)
            for byte,(pa,data,k) in zip(value,destinations):
                data[k]=byte;self.availability[pa-k][k]=1
            spans=[]
            for pa,_,_ in destinations:
                if spans and spans[-1][1]==pa:spans[-1][1]=pa+1
                else:spans.append([pa,pa+1])
            self.provenance.extend((start,end,('write',index,actor)) for start,end in spans)
            self.history.append(('write',actor,domain,va,len(value),[p for p,_,_ in destinations],value.hex()))
    def origin(self,pa):
        """Last actual writer/initial source; unavailable storage has no origin."""
        data,k=self.locate(pa)
        if not self.availability[pa-k][k]:raise KeyError(('physical uninitialized',hex(pa)))
        for start,end,source in reversed(self.provenance):
            if start<=pa<end:return source
        raise AssertionError('available byte without provenance')
    def atomic(self,domain,va,width,operation,operand,actor,order):
        """Single Normal-memory RMW on the resolved PA interval, no fake result."""
        if width not in (1,2,4,8) or va&(width-1):raise ValueError('atomic width/alignment')
        if operation not in ('add','or') or order not in ('relaxed','acquire','release','acq_rel'):raise ValueError('atomic operation/order')
        with self.lock:
            pas=[self.resolve(domain,va+i,'r') for i in range(width)]
            if pas!=list(range(pas[0],pas[0]+width)) or pas[0]&(width-1):raise ValueError('atomic physical interval')
            old=int.from_bytes(self.read(domain,va,width,actor),'little');mask=(1<<(8*width))-1
            new=(old+operand if operation=='add' else old|operand)&mask
            self.write(domain,va,new.to_bytes(width,'little'),actor)
            self.history.append(('atomic',actor,domain,va,pas[0],width,operation,order,old,new))
            return old
