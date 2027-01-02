"""Original instructions plus independently decoded component system registers."""
import copy,ctypes as C,mmap
import unicorn
from unicorn import arm64_const as A
B=0xfffffff027000000
# Encodings come directly from pinned m1n1 cpu_regs.h/apple_regs.json, not
# the executor's PC dispatch table. Direction/Rt are decoded from actual words.
REGISTER_ENCODINGS={
    (3,6,15,1,0):('sprr_config_el1',64),
    (3,6,15,1,5):('sprr_uperm_el0',64),
    (3,6,15,1,6):('sprr_pperm_el1',64),
    (3,6,15,3,1):('sprr_pmprr_el1',32),
    (3,6,15,1,2):('gxf_config_el1',64),
    (3,6,15,8,2):('gxf_abort_el1',64),
    (3,6,15,8,1):('gxf_enter_el1',64),
}


def original(physical,stack,initial,abi,control,words,boundary,epoch,request_base):
    physical_buffer=mmap.mmap(-1,len(physical));physical_buffer[:]=physical
    stack_buffer=mmap.mmap(-1,len(stack));stack_buffer[:]=stack
    pa_pointer=C.addressof(C.c_char.from_buffer(physical_buffer));stack_pointer=C.addressof(C.c_char.from_buffer(stack_buffer))
    integer=lambda off:int.from_bytes(physical[off:off+8],'little')
    root=integer(0x5bb30)&0xfffffffff000;physbase=abi['physical_base']
    u=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM);u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    mappings=[]
    def walk(va):
        table=root
        for level in(1,2,3):
            shift=integer(0xfc80+level*0x38+16);mask=integer(0xfc80+level*0x38+24)
            offset=table-physbase+((va&mask)>>shift)*8;assert 0<=offset<=len(physical)-8
            descriptor=integer(offset)
            if descriptor&3!=3:return None
            table=descriptor&0xfffffffff000
        return(table&~0x3fff)|(va&0x3fff)
    for region in abi['regions']:
        for page in range(region['pages']):
            va=region['virtual']+(page<<14);pa=walk(va)
            if pa is None:continue
            assert pa==region['physical']+(page<<14)
            u.mem_map_ptr(va,0x4000,unicorn.UC_PROT_ALL,pa_pointer+pa-physbase);mappings.append([hex(va),hex(pa)])
    u.mem_map_ptr(abi['lab_stack']['virtual'],len(stack),unicorn.UC_PROT_ALL,stack_pointer)
    reg=lambda n:getattr(A,'UC_ARM64_REG_'+n.upper())
    for i,v in enumerate(initial['x']):u.reg_write(reg('x'+str(i)),v)
    for i,q in enumerate(initial['q']):u.reg_write(reg('q'+str(i)),int.from_bytes(q,'little'))
    u.reg_write(reg('sp'),initial['sp']);u.reg_write(reg('nzcv'),initial['nzcv']<<28)
    bank=copy.deepcopy(control['registers']);trace=[];visited=[];effects=[];requests=[];current_epoch=epoch
    assert control['tlbi_force_broadcast']is False
    def instruction(u,pc,size,ctx):
        nonlocal current_epoch
        if pc==boundary:u.emu_stop();return
        word,text=words[pc-B];assert bytes(u.mem_read(pc,4))==word.to_bytes(4,'little')
        visited.append(pc)
        encoding=((word>>19)&3,(word>>16)&7,(word>>12)&15,(word>>8)&15,(word>>5)&7)
        if word&0xffc00000==0xd5000000 and encoding in REGISTER_ENCODINGS:
            name,width=REGISTER_ENCODINGS[encoding];rt=word&31;is_read=bool(word&(1<<21))
            if is_read:
                value=bank[name];u.reg_write(reg('x'+str(rt)),value);direction='read'
            else:
                value=u.reg_read(reg('x'+str(rt)));assert value<(1<<width)
                bank[name]=value;direction='write'
            trace.append(dict(pc=hex(pc),kind='register',direction=direction,register=name,value=hex(value),width=width))
            u.reg_write(reg('pc'),pc+4)
        elif word==0xd508871f:
            # Explicit empty local cache; this operation creates a maintenance
            # request. Its following DSB must complete it before ISB retires it.
            assert not any(not r['dsb']for r in requests)
            request=dict(id=request_base+len(requests)+1,dsb=False);requests.append(request)
            trace.append(dict(pc=hex(pc),kind='tlbi',operation='VMALLE1',scope='issuer-PE-only',invalidated=[]))
            u.reg_write(reg('pc'),pc+4)
        elif text in('dsb nsh','dsb sy'):
            assert requests and not requests[-1]['dsb'];requests[-1]['dsb']=True
            trace.append(dict(pc=hex(pc),kind='barrier',operation=text));u.reg_write(reg('pc'),pc+4)
        elif text=='isb':
            assert all(r['dsb']for r in requests);current_epoch+=1
            trace.append(dict(pc=hex(pc),kind='barrier',operation='isb'));u.reg_write(reg('pc'),pc+4)
    def memory(u,kind,address,width,value,ctx):
        pc=u.reg_read(reg('pc'))
        q=bytes(u.mem_read(address,width))if kind==unicorn.UC_MEM_READ else(value&((1<<(width*8))-1)).to_bytes(width,'little')
        effects.append(['r'if kind==unicorn.UC_MEM_READ else'w',pc,address,q.hex()])
    u.hook_add(unicorn.UC_HOOK_CODE,instruction);u.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,memory)
    u.emu_start(initial['pc'],0,count=1000)
    frame=dict(x=[u.reg_read(reg('x'+str(i)))for i in range(31)],
        q=[u.reg_read(reg('q'+str(i))).to_bytes(16,'little')for i in range(32)],sp=u.reg_read(reg('sp')),
        pc=u.reg_read(reg('pc')),nzcv=u.reg_read(reg('nzcv'))>>28)
    assert frame['pc']==boundary
    result=dict(physical=physical_buffer[:],stack=stack_buffer[:],frame=frame,trace=trace,bank=bank,
        visited=visited,effects=effects,mappings=mappings,epoch=current_epoch,requests=requests)
    del u;physical_buffer.close();stack_buffer.close();return result
