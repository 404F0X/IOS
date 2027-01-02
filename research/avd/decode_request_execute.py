"""Strict A64 caller with indexed-load preissue checks and existing PAC ABI."""
import unicorn
from unicorn import arm64_const as A
import capstone as cs
from capstone import arm64 as a64
from community_packet import registers,authenticate48,IA
from community_irq_copy import Missing,IB,DA,sign

MASK=(1<<64)-1


def execute(code,incoming,bus,*,boundaries=()):
    uc=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM)
    uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX);pages=set()
    def admit(a):
        page=a&~4095
        if page not in pages:uc.mem_map(page,4096);pages.add(page)
    for pc,raw in code.items():
        admit(pc)
        if raw:uc.mem_write(pc,raw)
    for a in boundaries:admit(a)
    # Preserve sparse validity, but batch contiguous bytes into Unicorn.
    start=None;chunk=bytearray()
    for a in sorted(bus.memory):
        admit(a)
        if chunk and a!=start+len(chunk):uc.mem_write(start,bytes(chunk));chunk=bytearray()
        if not chunk:start=a
        chunk.append(bus.memory[a])
    if chunk:uc.mem_write(start,bytes(chunk))
    for j,v in enumerate(incoming['x']):uc.reg_write(getattr(A,f'UC_ARM64_REG_X{j}'),v)
    for j,v in enumerate(incoming.get('q',[])):uc.reg_write(getattr(A,f'UC_ARM64_REG_Q{j}'),v)
    for name in ('sp','nzcv','fpcr','fpsr'):
        if name in incoming:uc.reg_write(getattr(A,'UC_ARM64_REG_'+name.upper()),incoming[name])
    md=cs.Cs(cs.CS_ARCH_ARM64,0);md.detail=True
    trace=[];events=[];bus.stop=None;pre=None
    def halt(detail):
        if bus.stop is None:bus.stop=detail
        uc.emu_stop()
    def reg(name):
        name={'fp':'x29','lr':'x30'}.get(name,name)
        return 0 if name in ('xzr','wzr')else uc.reg_read(getattr(A,'UC_ARM64_REG_'+name.upper()))
    def put(name,v):uc.reg_write(getattr(A,'UC_ARM64_REG_'+name.upper()),v)
    def auth(pointer,modifier,key,pc,op):
        result,ok=authenticate48(pointer,modifier,*key,algorithm='qarma5',version='base')
        events.append(dict(pc=pc,op=op,pointer=pointer,modifier=modifier,value=result,authenticated=ok))
        if not ok:halt(dict(kind='authentication',pc=pc,op=op))
        return result
    def instruction(machine,pc,size,user):
        nonlocal pre
        pre=registers(uc)
        if pc in boundaries:halt(dict(kind='component_boundary',pc=pc));return
        if pc not in code:halt(dict(kind='unbound_code',pc=pc));return
        if len(trace)>=3000:halt(dict(kind='instruction_budget',pc=pc));return
        raw=code[pc];i=next(md.disasm(raw,pc));op=i.mnemonic
        trace.append(dict(pc=pc,bytes=raw.hex()))
        if op.startswith(('ldr','ldur','ldp','ldnp')):
            operand=next((o for o in i.operands if o.type==a64.ARM64_OP_MEM),None)
            if operand is None:halt(dict(kind='unsupported_load_address',pc=pc));return
            mem=operand.mem;address=reg(i.reg_name(mem.base))+mem.disp
            if mem.index:
                idx=reg(i.reg_name(mem.index));ext=operand.ext
                if ext in (a64.ARM64_EXT_UXTW,a64.ARM64_EXT_SXTW):idx&=0xffffffff
                if ext==a64.ARM64_EXT_SXTW and idx&0x80000000:idx-=1<<32
                if ext==a64.ARM64_EXT_SXTX and idx>>63:idx-=1<<64
                if operand.shift.type not in (a64.ARM64_SFT_INVALID,a64.ARM64_SFT_LSL):
                    halt(dict(kind='unsupported_load_shift',pc=pc));return
                address+=idx<<operand.shift.value
            address&=MASK
            name=i.reg_name(i.operands[0].reg);name={'fp':'x29','lr':'x30'}.get(name,name)
            width=1 if op.endswith('b')else 2 if op.endswith('h')else {'x':8,'w':4,'q':16,'d':8,'s':4}[name[0]]
            if op.startswith(('ldp','ldnp')):width*=2
            missing=next((address+j for j in range(width)if address+j not in bus.memory),None)
            if missing is not None:
                halt(dict(kind='memory',pc=pc,address=address,width=width,first_missing=missing));return
        if op=='pacibsp':
            v=sign(reg('x30'),reg('sp'),IB);put('x30',v);put('pc',pc+4)
            events.append(dict(pc=pc,op=op,value=v))
        elif op in ('autibsp','retab'):
            v=auth(reg('x30'),reg('sp'),IB,pc,op)
            if bus.stop is None:put('x30',v);put('pc',v if op=='retab'else pc+4)
        elif op in ('pacda','autda'):
            x,y=[i.reg_name(o.reg)for o in i.operands]
            v=sign(reg(x),reg(y),DA)if op=='pacda'else auth(reg(x),reg(y),DA,pc,op)
            if bus.stop is None:put(x,v);put('pc',pc+4)
            if op=='pacda':events.append(dict(pc=pc,op=op,value=v))
        elif op in ('blraa','braa'):
            x,y=[i.reg_name(o.reg)for o in i.operands];v=auth(reg(x),reg(y),IA,pc,op)
            if bus.stop is None:
                if op=='blraa':put('x30',pc+4)
                put('pc',v)
        elif op=='mrs':halt(dict(kind='system_register',pc=pc,operand=i.op_str))
    def read(machine,access,a,n,value,user):
        try:v=bus.read(reg('pc'),a,n)
        except Missing as e:halt(e.detail);return
        uc.mem_write(a,v.to_bytes(n,'little'))
    def write(machine,access,a,n,v,user):
        try:bus.write(reg('pc'),a,n,v)
        except Missing as e:halt(e.detail)
    def unmapped(machine,access,a,n,value,user):admit(a);admit(a+n-1);return True
    uc.hook_add(unicorn.UC_HOOK_CODE,instruction)
    uc.hook_add(unicorn.UC_HOOK_MEM_READ,read);uc.hook_add(unicorn.UC_HOOK_MEM_WRITE,write)
    uc.hook_add(unicorn.UC_HOOK_MEM_READ_UNMAPPED,unmapped)
    try:uc.emu_start(incoming['pc'],0)
    except unicorn.UcError as e:
        if bus.stop is None:bus.stop=dict(kind='unicorn_error',pc=reg('pc'),error=str(e))
    blocked=bus.stop['kind']in ('memory','write_backing','authentication','unsupported_load_address','unsupported_load_shift','system_register')
    return dict(frame=pre if blocked else registers(uc),stop=bus.stop,trace=trace,
        retired_instructions=len(trace)-int(blocked),architecture_events=events)
