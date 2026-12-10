"""Execute pinned m1n1 SEP protocol methods over an explicit register backend.

The register layout is m1n1's ASCRegs contract. Native T8132 ASCWrapV6 MMIO
values/side effects and SEP firmware execution are separate target inputs.
"""
from __future__ import annotations

import ast
from collections import defaultdict, deque
from enum import IntEnum
import hashlib
from pathlib import Path
import struct
import sys
import types

try:
    from .community_codec import CommunitySEPCodec, PIN
except ImportError:
    from community_codec import CommunitySEPCodec, PIN

ASC_HASH='33ea96d4032ed299178040efd8a8813351075b34d0b451499ac816d8c3715695'


class NeedInput(Exception):
    def __init__(self,kind,**fields):
        self.detail=dict(kind=kind,**fields)
        super().__init__(str(self.detail))


def unsigned(value,bits,label):
    if type(value)is not int or not 0<=value<(1<<bits):
        raise ValueError(label+' must be an unsigned '+str(bits)+'-bit integer')
    return value


class OriginalProtocol:
    """Untouched original class definitions, without hardware package imports."""
    def __init__(self,source_root):
        self.codec=CommunitySEPCodec(source_root)
        self.utils=sys.modules[self.codec.message_type.__bases__[0].__module__]
        asc_path=Path(source_root)/'proxyclient/m1n1/hw/asc.py'
        asc_raw=asc_path.read_bytes()
        if hashlib.sha256(asc_raw).hexdigest()!=ASC_HASH:
            raise ValueError('pinned ASC source mismatch')
        names=('R_MBOX_CTRL','R_CPU_CONTROL','R_CPU_STATUS','R_INBOX1','R_OUTBOX1','ASCRegs')
        asc_namespace=dict(self.utils.__dict__)
        asc_namespace.update(__name__='_sep_original_asc_'+PIN,__file__=str(asc_path))
        self._compile_classes(asc_raw,asc_path,names,asc_namespace)
        self.asc_type=asc_namespace['ASCRegs']
        self.control_type=asc_namespace['R_MBOX_CTRL']
        sep_path=Path(source_root)/'proxyclient/m1n1/hw/sep.py'
        namespace=dict(self.utils.__dict__)
        namespace.update(__name__='_sep_original_session_'+PIN,__file__=str(sep_path),
            struct=struct,IntEnum=IntEnum,defaultdict=defaultdict,deque=deque,
            ASCRegs=self.asc_type,SEPMessage=self.codec.message_type)
        self._compile_classes(sep_path.read_bytes(),sep_path,
            ('BootRomMsg','BootRomStatus','SEPShMem','SEP'),namespace)
        self.sep_type=namespace['SEP']
        self.registers={name:dict(offset=offset,width_bits=cls.__WIDTH__)
            for name,(offset,cls)in self.asc_type._namemap.items()}

    @staticmethod
    def _compile_classes(raw,path,names,namespace):
        tree=ast.parse(raw,filename=str(path))
        definitions=[n for n in tree.body if isinstance(n,ast.ClassDef)and n.name in names]
        if [n.name for n in definitions]!=list(names):
            raise ValueError('pinned class definitions missing or reordered')
        exec(compile(ast.Module(body=definitions,type_ignores=[]),str(path),'exec'),namespace)


class SoftwareMailbox:
    """Finite software FIFO contract for the original ASC register client.

    OUTBOX0 observes the front record; OUTBOX1 commits its dequeue. INBOX0
    latches a word and INBOX1 commits a record. This contract is explicit;
    its native ASCWrapV6 implementation must be separately bound to target code.
    """
    def __init__(self,protocol,*,base=0):
        self.base=unsigned(base,64,'register base');self.protocol=protocol
        self.addresses={base+row['offset']:(name,row['width_bits'])for name,row in protocol.registers.items()}
        if max(self.addresses)+8>1<<64:raise ValueError('register window exceeds uint64')
        self.outbox=deque();self.inbox=[];self.inbox0=None;self.outbox0_read=False;self.trace=[]

    def supply_outbox(self,word0,word1=0,*,origin):
        unsigned(word0,64,'outbox word0');unsigned(word1,64,'outbox word1')
        if not isinstance(origin,str)or not origin:raise ValueError('message origin required')
        self.outbox.append(dict(word0=word0,word1=word1,origin=origin))

    def _register(self,address,width):
        result=self.addresses.get(address)
        if result is None or result[1]!=width:
            raise NeedInput('ASC_register_access',address=address,width_bits=width)
        return result[0]

    def read(self,address,*,width):
        name=self._register(address,width)
        if name=='OUTBOX_CTRL':
            value=int(self.protocol.control_type(EMPTY=int(not self.outbox)))
        elif name=='OUTBOX0':
            if not self.outbox:raise NeedInput('empty_software_outbox',register=name)
            value=self.outbox[0]['word0'];self.outbox0_read=True
        elif name=='OUTBOX1':
            if not self.outbox or not self.outbox0_read:
                raise NeedInput('software_outbox_pair_order',register=name)
            value=self.outbox.popleft()['word1'];self.outbox0_read=False
        else:raise NeedInput('ASC_register_value',register=name,address=address,width_bits=width)
        self.trace.append(dict(op='read',register=name,address=address,width_bits=width,value=value))
        return value

    def write(self,address,value,*,width):
        name=self._register(address,width);unsigned(value,width,name)
        if name=='INBOX0':self.inbox0=value
        elif name=='INBOX1':
            if self.inbox0 is None:raise NeedInput('software_inbox_pair_order',register=name)
            self.inbox.append(dict(word0=self.inbox0,word1=value));self.inbox0=None
        else:raise NeedInput('ASC_register_write',register=name,address=address,width_bits=width)
        self.trace.append(dict(op='write',register=name,address=address,width_bits=width,value=value))

    def snapshot(self):
        return dict(kind='explicit software ASC FIFO contract',base=self.base,
            outbox=list(self.outbox),inbox=list(self.inbox),inbox0=self.inbox0,
            outbox0_read=self.outbox0_read,trace=list(self.trace))

    @classmethod
    def restore(cls,protocol,saved):
        if saved['kind']!='explicit software ASC FIFO contract':raise ValueError('wrong mailbox contract')
        backend=cls(protocol,base=saved['base'])
        for row in saved['outbox']:backend.supply_outbox(**row)
        for row in saved['inbox']:
            unsigned(row['word0'],64,'saved inbox0');unsigned(row['word1'],64,'saved inbox1')
        if saved['inbox0']is not None:unsigned(saved['inbox0'],64,'saved pending inbox0')
        if type(saved['outbox0_read'])is not bool:raise ValueError('saved outbox phase must be boolean')
        if saved['outbox0_read']and not backend.outbox:raise ValueError('saved read phase without an outbox record')
        backend.inbox=list(saved['inbox']);backend.inbox0=saved['inbox0']
        backend.outbox0_read=saved['outbox0_read'];backend.trace=list(saved['trace'])
        return backend


class _OperationBudget:
    def __init__(self,backend):self.backend=backend;self.remaining=0
    def start(self,budget):
        if type(budget)is not int or budget<1:raise ValueError('positive register operation budget required')
        self.remaining=budget
    def _take(self,op,address,width):
        if not self.remaining:raise NeedInput('register_operation_budget',operation=op,address=address,width_bits=width)
        self.remaining-=1
    def read(self,address,*,width):
        self._take('read',address,width);return self.backend.read(address,width=width)
    def write(self,address,value,*,width):
        self._take('write',address,width);self.backend.write(address,value,width=width)


class CommunitySEPSession:
    """Original m1n1 SEP protocol methods, given explicit port/state inputs.

    Protocol-only construction supplies the three exact original queue/name
    dictionaries and ASCRegs. SEP.__init__/boot/DART/shared-memory methods do
    not run. Backend failures preserve all completed operations for inspection.
    """
    def __init__(self,protocol,backend,*,base,operation_budget=256):
        self.protocol=protocol;self.backend=backend;self.operation_budget=operation_budget
        self.io=_OperationBudget(backend)
        self._sep=protocol.sep_type.__new__(protocol.sep_type)
        self._sep.asc=protocol.asc_type(self.io,base)
        self._sep.epnum2name={};self._sep.epname2num={};self._sep.msgs=defaultdict(deque)
        self.base=base

    def send_raw(self,value):
        self.protocol.codec.decode(value);self.io.start(self.operation_budget)
        self._sep.send_msg(self.protocol.codec.message_type(value))

    def pump(self):
        self.io.start(self.operation_budget);self._sep._try_recv_msgs()

    def receive(self,endpoint):
        unsigned(endpoint,8,'endpoint');self.io.start(self.operation_budget)
        message=self._sep.recv_msg(endpoint,block=False)
        return None if message is None else int(message)

    def snapshot(self):
        if not isinstance(self.backend,SoftwareMailbox):raise NeedInput('serializable_backend_state')
        return dict(schema=1,source_pin=PIN,scope='original SEP protocol on explicit software FIFO; native MMIO unbound',
            base=self.base,operation_budget=self.operation_budget,
            endpoints=[dict(number=k,name=v)for k,v in sorted(self._sep.epnum2name.items())],
            names=[dict(name=k,number=v)for k,v in sorted(self._sep.epname2num.items())],
            messages=[dict(endpoint=k,values=[int(v)for v in queue])for k,queue in sorted(self._sep.msgs.items())],
            mailbox=self.backend.snapshot())

    @classmethod
    def restore(cls,protocol,saved):
        if saved['schema']!=1 or saved['source_pin']!=PIN:raise ValueError('wrong protocol checkpoint')
        backend=SoftwareMailbox.restore(protocol,saved['mailbox'])
        if backend.base!=saved['base']:raise ValueError('saved register base mismatch')
        session=cls(protocol,backend,base=saved['base'],operation_budget=saved['operation_budget'])
        for row in saved['endpoints']:
            unsigned(row['number'],8,'saved endpoint');session._sep.epnum2name[row['number']]=row['name']
        for row in saved['names']:
            unsigned(row['number'],8,'saved reverse endpoint');session._sep.epname2num[row['name']]=row['number']
        for row in saved['messages']:
            endpoint=unsigned(row['endpoint'],8,'saved message endpoint')
            queue=session._sep.msgs[endpoint]
            for value in row['values']:
                protocol.codec.decode(value);queue.append(protocol.codec.message_type(value))
        return session
