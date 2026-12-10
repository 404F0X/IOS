"""Target SEP discovery catalog and registration: strict component execution.

No mailbox/device access. Original words are selected from the supplied KC.
Catalog advertisements and AP endpoint-object registration are separate tables.
"""
import argparse
import ast
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess
import sys
import textwrap

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import *

import send as common
from target import image_binding, B

DISCOVERY, ENDPOINT_INIT = B+0x94f6884, B+0x95018dc
DISCOVERY_INIT = B+0x94f6820
TABLE = B+0xad79b00
DISCOVERY_VTABLE, WORKLOOP_VTABLE = B+0x7cf7c28, B+0x7a98b68
MRS_PC = B+0x8647614
RANGES = [
    (DISCOVERY, B+0x94f6b30, 'AppleSEPDiscovery::_msgReceived'),
    (B+0x94f6b30, B+0x94f6b60, 'discovery lookup by endpoint'),
    (B+0x94f6b60, B+0x94f6b90, 'discovery lookup by name'),
    (B+0x94f6b90, B+0x94f6bc4, 'AppleSEPDiscovery::_exposeNub'),
    (B+0x94f6050, B+0x94f6114, 'AppleSEPDeviceService creation'),
    (B+0x8649000, B+0x864900c, 'IOEventSource::getWorkLoop'),
    (B+0x8647608, B+0x8647624, 'IOWorkLoop::inGate'),
    (DISCOVERY_INIT, DISCOVERY, 'AppleSEPDiscovery::_init'),
    (ENDPOINT_INIT, B+0x9501b70, 'AppleSEPEndpoint::initWithOptions'),
]
LAB_KEYS = {
    'IB': (0xa4376e91d50bc82f, 0x5d09c7b3e1268af4),
    'IA': (0x3c051e7a9264bfd8, 0x71f2b4680d9e53ac),
    'DA': (0x5b1a76d20f843ec9, 0xe420b958ac136f07),
}


def image_identity(raw):
    """Read the actual AppleSEPManager fileset member, not a guessed class map."""
    pos=32
    for _ in range(struct.unpack_from('<I',raw,16)[0]):
        command,width=struct.unpack_from('<II',raw,pos)
        if command==0x80000035:
            vmaddr,fileoff,nameoff=struct.unpack_from('<QQI',raw,pos+8)
            name=raw[pos+nameoff:raw.index(b'\0',pos+nameoff)].decode()
            if name=='com.apple.driver.AppleSEPManager':
                cursor=fileoff+32;segments=[];uuid=None
                for _ in range(struct.unpack_from('<I',raw,fileoff+16)[0]):
                    kind,size=struct.unpack_from('<II',raw,cursor)
                    if kind==0x19:
                        seg,va,vm,offset,length=struct.unpack_from('<16sQQQQ',raw,cursor+8)
                        segments.append(dict(name=seg.rstrip(b'\0').decode(),address=hex(va),
                                             size=vm,file_offset=offset,file_size=length))
                    elif kind==0x1b:
                        uuid=raw[cursor+8:cursor+24].hex()
                    cursor+=size
                return dict(identifier=name,header_address=hex(vmaddr),header_file_offset=fileoff,
                            LC_UUID=uuid,segments=segments)
        pos+=width
    raise ValueError('target AppleSEPManager fileset member missing')


def build(kernel, artifacts, output):
    raw, parsed, image, fixups = image_binding(kernel)
    member=image_identity(raw)
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    cs.detail = True
    def read(address, width):
        return bytes(image.raw_byte(address+n) for n in range(width))
    decoded, functions = [], []
    for first, last, name in RANGES:
        instructions = list(cs.disasm(read(first, last-first), first))
        assert len(instructions)*4 == last-first
        decoded.extend(instructions)
        functions.append(dict(entry=hex(first), end=hex(last), name=name,
                              words=[[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str] for i in instructions]))
    r77 = artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift = artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns = dict(globals())
    tree = ast.parse(lift.read_text())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n, ast.FunctionDef)],
                            type_ignores=[]), str(lift), 'exec'), ns)
    old = (r77/'build.py').read_text()
    loop = next(n for n in ast.walk(ast.parse(old)) if isinstance(n, ast.For)
                and isinstance(n.target, ast.Name) and n.target.id == 'i'
                and isinstance(n.iter, ast.Name) and n.iter.id == 'decoded')
    translate = textwrap.dedent(ast.get_source_segment(old, loop))
    # The R40 pure translator already implements MADD; retain the R77 ISA closure.
    first, last = min(a for a,z,n in RANGES), max(z for a,z,n in RANGES)
    context = dict(globals(), ns=ns, raw=read(first,last-first), off=0, va=first,
                   decoded=decoded, cases=[], words=[], unsupported=[], calls=set(), emitted=set())
    exec(compile(translate, __file__+':original-R77-translation-loop', 'exec'), context)
    assert not context['unsupported'], context['unsupported']
    output.mkdir(parents=True, exist_ok=True)
    directory = output/'map'
    directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text('\n'.join(context['cases'])+'\n')
    for name in ('map.c','map.h'):
        (directory/name).write_bytes((r77/name).read_bytes())
    (directory/'source-receipt.json').write_text(json.dumps(dict(functions=functions,
        unsupported=[], target_kernel=str(kernel), new_instructions=len(decoded)),indent=2)+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    # Original image relocations are inputs only at explicitly selected vtable/GOT slots.
    slots = [DISCOVERY_VTABLE+0xc8, WORKLOOP_VTABLE+0x98,
             B+0x7cf9a20, B+0x7cf7008]
    superclass = fixups[B+0x7cf7008]['target']
    slots.append(superclass+0xf0)
    bindings = {hex(a):fixups[a] for a in slots}
    assert fixups[DISCOVERY_VTABLE+0xc8]['target'] == B+0x8649000
    assert fixups[WORKLOOP_VTABLE+0x98]['target'] == B+0x8647608
    assert fixups[B+0x7cf9a20]['target'] == ENDPOINT_INIT
    assert read(B+0x7496126,18) == b'AppleSEPDiscovery\0'
    assert read(B+0x7499aee,17) == b'AppleSEPEndpoint\0'
    pcs = {i.address for i in decoded}
    source = dict(target_kernel=str(kernel), code_build='21G93', fileset_member=member, functions=functions,
                  word_count=len(decoded), words=context['words'], fixups=bindings,
                  unimplemented_direct_targets=[hex(a) for a in sorted(context['calls']-pcs)],
                  global_endpoint_table=dict(address=hex(TABLE), slots=32, writer=hex(B+0x9501b28),
                     enclosing_function=hex(ENDPOINT_INIT), index_source='UInt32 endpoint->_index at +0x60',
                     synchronization='manager+0xa50 simple lock, queue drain before STR'),
                  discovery=dict(class_name='AppleSEPDiscovery', class_name_address=hex(B+0x7496126),
                     instance_size=0xa98, metaclass=hex(B+0xad79970), superclass_metaclass=hex(B+0xad79ad8),
                     vtable=hex(DISCOVERY_VTABLE), constructor=hex(B+0x94f67a0),
                     initializer=hex(DISCOVERY_INIT), callback=hex(DISCOVERY),
                     manager_pointer_writer=hex(B+0x95172e4), manager_offset=0xe0,
                     callback_signed_at=hex(B+0x94f684c), callback_IA_modifier=hex(0x1810),
                     receive_method_slot=hex(DISCOVERY_VTABLE+0x118),
                     receive_method_fixup=fixups[DISCOVERY_VTABLE+0x118],
                     receive_handler=hex(B+0x950238c),
                     receive_queue_push=hex(B+0x9501c5c),
                     workloop_signal_slot=hex(DISCOVERY_VTABLE+0xf0),
                     workloop_signal_fixup=fixups[DISCOVERY_VTABLE+0xf0],
                     catalog_count_offset=0xa90, initial_count_writer=hex(B+0x94f6870),
                     row_offset=0xa9, row_stride=10, row_capacity=253,
                     row_fields={'active':0,'name_u32':1,'endpoint_u8':5,'version_bytes':6},
                     advertisement_writer=hex(B+0x94f6ae4), active_writer=hex(B+0x94f6a84)),
                  native_SEP_messages_supplied=False, crypto_body_recovered=False)
    assert source['discovery']['receive_method_fixup']['target']==B+0x950238c
    (output/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (output/'target.asm').write_text('\n'.join(' '.join(w)for w in context['words'])+'\n')
    return source


class Architecture:
    """Explicit software PAC profile and ordered TPIDR sample; no native defaults."""
    def __init__(self, source, samples=()):
        self.sites = {int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])
                      for w in source['words'] if w[2] in ('pacibsp','retab','autibsp','autda','pacda','pacia','blraa','mrs')}
        self.samples = list(samples)
        self.index = 0
        self.events = []
        self.required = None

    def operation(self, pc, word, pointer, modifier):
        expected, operation = self.sites[pc]
        assert expected == word
        if operation == 'mrs':
            if self.index == len(self.samples):
                self.required = dict(kind='architecture',pc=pc,word=word,register='TPIDR_EL1',
                                     sample_index=self.index,role='IOWorkLoop::inGate current-thread comparison')
                raise KeyError(self.required)
            sample = self.samples[self.index]
            assert (sample['pc'],sample['word'],sample['register']) == (pc,word,'TPIDR_EL1')
            self.index += 1
            self.events.append(dict(pc=hex(pc),operation=operation,register='TPIDR_EL1',
                                    value=hex(sample['value']),origin=sample['origin']))
            return sample['value']
        key = {'pacibsp':'IB','retab':'IB','autibsp':'IB','autda':'DA',
               'pacda':'DA','pacia':'IA','blraa':'IA'}[operation]
        lo, hi = LAB_KEYS[key]
        if operation in ('pacibsp','pacda','pacia'):
            value = common.qarma.sign_canonical48(pointer,modifier,lo,hi,algorithm='qarma5',version='base')
        else:
            value, matched = common.authenticate48(pointer,modifier,lo,hi,algorithm='qarma5',version='base')
            if not matched:
                self.required = dict(kind='authenticated_pointer',pc=pc,key=key,raw=pointer,modifier=modifier)
                raise KeyError(self.required)
        self.events.append(dict(pc=hex(pc),operation=operation,key=key,software_LAB=True))
        return value


def sign(key,pointer,modifier):
    return common.qarma.sign_canonical48(pointer,modifier,*LAB_KEYS[key],algorithm='qarma5',version='base')


class State(common.State):
    def load(self,address,width,pc):
        # Only explicit source-issued relocations, not image-backed runtime zeroes.
        record = self.source['fixups'].get(hex(address)) if width == 8 else None
        if record is not None:
            assert not any(address+n in self.memory for n in range(width))
            target = record['target']
            if record['auth']:
                modifier = common.blend(address,record['diversity']) if record['addrdiv'] else record['diversity']
                target = sign(('IA','IB','DA','DB')[record['key']],target,modifier)
            self.trace.append(dict(op='load',pc=pc,address=address,width=width,value=target,
                                   source='target image fixup; explicit software LAB PAC profile'))
            return target
        return super().load(address,width,pc)


def required(frame,bus,arch,return_pc):
    if frame.error == 0 and frame.pc == return_pc:
        return None
    if frame.error == 1:
        return bus.required
    if frame.error == 3:
        return arch.required
    if frame.error == 2:
        return dict(kind='service',target=frame.pc,call_pc=frame.x[30]-4,
                    args=list(frame.x[:6]))
    raise AssertionError((hex(frame.pc),frame.error,hex(frame.detail)))


def restore(path,source,artifacts):
    import gzip
    with gzip.open(path,'rt') as stream:
        saved=json.load(stream)
    if saved['LAB'] != 'SEP discovery catalog function-entry ABI; independent explicit LAB object/workloop/gate/thread state':
        raise ValueError('own endpoint-registry checkpoint required')
    state=State(source=source)
    for block in saved['memory']:
        address=int(block['address'],16)
        for n,byte in enumerate(bytes.fromhex(block['data_hex'])):
            if address+n in state.memory:raise ValueError('overlapping own RAM')
            state.memory[address+n]=byte
    state.trace=saved['trace']
    abi=common.load_abi(artifacts)
    frame=abi.Frame()
    prior=saved['frame']
    frame.x[:]=[int(v,16)for v in prior['x']]
    frame.sp,frame.pc,frame.nzcv=(int(prior[k],16)for k in ('sp','pc','nzcv'))
    frame.error,frame.detail=prior['error'],int(prior['detail'],16)
    C.memmove(C.addressof(frame.q),bytes.fromhex(prior['q']),C.sizeof(frame.q))
    arch=Architecture(source,saved['architecture_samples'])
    arch.index=saved['architecture_sample_index']
    if not 0<=arch.index<=len(arch.samples):raise ValueError('invalid architecture sample cursor')
    if saved['software_LAB_keys']!={key:list(map(hex,pair))for key,pair in LAB_KEYS.items()}:
        raise ValueError('different software LAB PAC profile')
    arch.events=saved['architecture_events']
    return saved,state,abi,frame,arch


class Result(C.Structure):
    _fields_=[(name,common.U)for name in ('stop_pc','call_pc','completed')]


def readable(state,source,discovery,message,*,library,samples,initializer=False):
    """Independent semantic C; compare persistent writes/accesses, not stack ABI."""
    errors=[]
    architecture=Architecture(source,samples)
    def protect(fn,out):
        try:out[0]=fn();return 1
        except common.NeedInput as exc:errors.append(exc.detail);return 0
        except KeyError:
            errors.append(architecture.required);return 0
        except BaseException as exc:errors.append(exc);return 0
    @common.READ
    def read(ctx,pc,address,width,out):return protect(lambda:state.load(address,width,pc),out)
    @common.WRITE
    def write(ctx,pc,address,width,value):
        try:state.store(address,width,value,pc);return 1
        except common.NeedInput as exc:errors.append(exc.detail);return 0
        except BaseException as exc:errors.append(exc);return 0
    @common.AUTH
    def arch(ctx,pc,kind,pointer,modifier,out):
        def operation():
            word,mnemonic=architecture.sites[pc]
            assert mnemonic == ('autda','blraa','mrs','pacia')[kind]
            return architecture.operation(pc,word,pointer,modifier)
        return protect(operation,out)
    class Env(C.Structure):
        _fields_=[('ctx',C.c_void_p),('read',common.READ),('write',common.WRITE),('arch',common.AUTH)]
    env=Env(None,read,write,arch)
    lib=C.CDLL(str(library))
    function=getattr(lib,'sep_discovery_init_prefix'if initializer else'sep_discovery_message')
    function.argtypes=[C.POINTER(Env),common.U,common.U,C.POINTER(Result)]
    result=Result()
    status=function(C.byref(env),discovery,message,C.byref(result))
    if errors and isinstance(errors[0],BaseException):raise errors[0]
    return dict(status=status,required=errors[0]if errors else None,
                result={name:getattr(result,name)for name,_ in Result._fields_})


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('kernel','artifacts','output'):parser.add_argument('--'+key,type=Path,required=True)
    build(**vars(parser.parse_args()))
