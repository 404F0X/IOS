"""Original-word oracle: independent GENTER register/exception model and PA walk."""
import copy,ctypes as C,mmap
import unicorn
from unicorn import arm64_const as A
B=0xfffffff027000000

def original(physical,stack,initial,abi,context,words,boundary):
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
    model=copy.deepcopy(context);trace=[];visited=[];effects=[]
    pstate=model['physical_pstate']
    def instruction(u,pc,size,ctx):
        nonlocal pstate
        if pc==boundary:u.emu_stop();return
        word,text=words[pc-B];assert bytes(u.mem_read(pc,4))==word.to_bytes(4,'little')
        visited.append(pc)
        if word==0x00201420:
            # Original custom word decoded here, independently of executor.
            assert model['current']=='SPTM' # saved component is already GL
            w=model['worlds']['SPTM'];e=w['exception'];m=model['mmu_el20']
            link=(pstate&~15)|9
            e['spsr']=link;e['elr']=pc+4;e['esr']=0xfe010000;e['aspsr']|=1
            pstate=((link|0x3c0)&~15)|5
            mask=0xc8002000;pac=m['sctlr']&mask
            if (m['apctl']&1) and (m['apctl']&8):pac|=mask
            model['physical_pstate']=pstate;model['effective_pac_mask']=pac
            model['genter_link']=dict(from_guarded=True,world_switched=False,mmu_switched=False,
                saved_return_pc=pc+4,target=B+0x6b838)
            trace.append(dict(pc=pc,kind='genter',link_pc=pc+4,link_pstate=link,
                pstate=pstate,target=B+0x6b838,sp=u.reg_read(reg('sp')),effective_pac_mask=pac))
            u.reg_write(reg('pc'),B+0x6b838)
        elif word&0xfff00000==0xd5100000:
            encoding=((word>>19)&3,(word>>16)&7,(word>>12)&15,(word>>8)&15,(word>>5)&7)
            assert encoding==(3,6,15,11,1)
            value=u.reg_read(reg('x'+str(word&31)));model['tpidr_gl2']=value
            trace.append(dict(pc=pc,kind='tpidr_gl2',value=value));u.reg_write(reg('pc'),pc+4)
    def memory(u,kind,address,width,value,ctx):
        effects.append([kind,u.reg_read(reg('pc')),address,width])
    u.hook_add(unicorn.UC_HOOK_CODE,instruction);u.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,memory)
    u.emu_start(initial['pc'],0,count=100)
    frame=dict(x=[u.reg_read(reg('x'+str(i)))for i in range(31)],
        q=[u.reg_read(reg('q'+str(i))).to_bytes(16,'little')for i in range(32)],sp=u.reg_read(reg('sp')),
        pc=u.reg_read(reg('pc')),nzcv=u.reg_read(reg('nzcv'))>>28)
    assert frame['pc']==boundary
    result=dict(physical=physical_buffer[:],stack=stack_buffer[:],frame=frame,trace=trace,model=model,
        visited=visited,effects=effects,mappings=mappings)
    del u;physical_buffer.close();stack_buffer.close();return result
