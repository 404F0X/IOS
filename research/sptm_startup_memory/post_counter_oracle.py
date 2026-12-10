"""New caller original words; independent PA mappings and precise load-fault receipt."""
import ctypes as C,mmap
import unicorn
from unicorn import arm64_const as A
from research.sptm.owner_pac import qarma,authenticate48
B=0xfffffff027000000

def original(physical,stack,initial,abi,kb,loader_address,loader_data,words,boundary,*,architecture=None,expected_fault=None):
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
    loader_size=(len(loader_data)+0x3fff)&~0x3fff
    loader_buffer=mmap.mmap(-1,loader_size);loader_buffer[:len(loader_data)]=loader_data
    loader_pointer=C.addressof(C.c_char.from_buffer(loader_buffer))
    u.mem_map_ptr(loader_address,loader_size,unicorn.UC_PROT_READ,loader_pointer)
    visited=[];effects=[];read_count=0;query_names=[]
    def instruction(u,pc,size,ctx):
        if pc==boundary:u.emu_stop();return
        word,text=words[pc-B];assert bytes(u.mem_read(pc,4))==word.to_bytes(4,'little');visited.append(pc)
        if pc==B+0x72858:
            address=u.reg_read(reg('x0'));query_names.append(bytes(u.mem_read(address,32)).split(b'\0',1)[0].decode())
        if architecture is not None and architecture(u,pc,word,text,reg):return
        if text=='pacibsp':
            value=qarma.sign_canonical48(u.reg_read(reg('x30')),u.reg_read(reg('sp')),kb['key_lo'],kb['key_hi'],algorithm=kb['algorithm'],version=kb['version'])
            u.reg_write(reg('x30'),value);u.reg_write(reg('pc'),pc+4)
        elif text in('retab','autibsp'):
            value,ok=authenticate48(u.reg_read(reg('x30')),u.reg_read(reg('sp')),kb['key_lo'],kb['key_hi'],algorithm=kb['algorithm'],version=kb['version']);assert ok
            if text=='autibsp':u.reg_write(reg('x30'),value)
            u.reg_write(reg('pc'),value if text=='retab'else pc+4)
    def memory(u,kind,address,width,value,ctx):
        nonlocal read_count
        if kind==unicorn.UC_MEM_READ:read_count+=1;return
        pc=u.reg_read(reg('pc'));q=(value&((1<<(width*8))-1)).to_bytes(width,'little')
        effects.append(['w',pc,address,q.hex()])
    faults=[]
    def invalid(u,kind,address,width,value,ctx):
        faults.append(dict(kind=kind,pc=u.reg_read(reg('pc')),address=address,width=width))
        return False
    u.hook_add(unicorn.UC_HOOK_MEM_INVALID,invalid)
    u.hook_add(unicorn.UC_HOOK_CODE,instruction);u.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,memory)
    try:u.emu_start(initial['pc'],0,count=1000000)
    except unicorn.UcError:
        if expected_fault is None:raise
        assert faults==[dict(kind=unicorn.UC_MEM_READ_UNMAPPED,**expected_fault)]
    else:assert expected_fault is None
    frame=dict(x=[u.reg_read(reg('x'+str(i)))for i in range(31)],q=[u.reg_read(reg('q'+str(i))).to_bytes(16,'little')for i in range(32)],
        sp=u.reg_read(reg('sp')),pc=u.reg_read(reg('pc')),nzcv=u.reg_read(reg('nzcv'))>>28)
    assert frame['pc']==(boundary if expected_fault is None else expected_fault['pc'])
    result=dict(frame=frame,physical=physical_buffer[:],stack=stack_buffer[:],visited=visited,writes=effects,read_count=read_count,query_names=query_names,faults=faults)
    del u;physical_buffer.close();stack_buffer.close();loader_buffer.close();return result
