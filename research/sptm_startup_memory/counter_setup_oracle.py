"""Original-word oracle, independent system-bank model and physical page walk."""
import copy,ctypes as C,mmap
import unicorn
from unicorn import arm64_const as A
from research.sptm.owner_pac import qarma
B=0xfffffff027000000

def original(physical,stack,initial,abi,kb,context,cpu,gstate,words,boundary):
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
    regs=dict(agt_el1=None,agt_el12=None,ttbr0_el1=context['ttbr0_sample'],tpidr_el2=cpu['tpidr_el2'])
    trace=[];visited=[];effects=[];sample_index=0
    def instruction(u,pc,size,ctx):
        nonlocal sample_index
        if pc==boundary:u.emu_stop();return
        word,text=words[pc-B];assert bytes(u.mem_read(pc,4))==word.to_bytes(4,'little');visited.append(pc)
        enc=((word>>19)&3,(word>>16)&7,(word>>12)&15,(word>>8)&15,(word>>5)&7);rt=word&31
        if text=='pacibsp':
            value=qarma.sign_canonical48(u.reg_read(reg('x30')),u.reg_read(reg('sp')),kb['key_lo'],kb['key_hi'],algorithm=kb['algorithm'],version=kb['version'])
            u.reg_write(reg('x30'),value);u.reg_write(reg('pc'),pc+4)
        elif word&0xffc00000==0xd5000000 and text.split()[0]in('mrs','msr'):
            read=bool(word&(1<<21));name={(3,1,15,1,5):'agt_el1',(3,4,15,14,6):'agt_el12',
                (3,0,2,0,0):'ttbr0_el1',(3,4,13,0,2):'tpidr_el2',(3,6,15,8,0):'mode',
                (3,6,15,11,1):'cpu',(3,0,0,0,0):'midr_el1'}[enc]
            if read:
                if name=='mode':value=1
                elif name=='cpu':value=gstate['tpidr_gl2']
                elif name=='midr_el1':
                    sample=context['read_samples'][sample_index];assert sample['pc']==pc and sample['word']==word
                    value=sample['value'];sample_index+=1
                else:value=regs[name]
                if rt!=31:u.reg_write(reg('x'+str(rt)),value)
            else:value=u.reg_read(reg('x'+str(rt)));regs[name]=value
            trace.append(dict(pc=pc,kind='read'if read else'write',name=name,value=value));u.reg_write(reg('pc'),pc+4)
        elif word==0xf8bfc108:
            address=u.reg_read(reg('x8'));q=bytes(u.mem_read(address,8));u.reg_write(reg('x8'),int.from_bytes(q,'little'))
            effects.append(['r',pc,address,q.hex()]);u.reg_write(reg('pc'),pc+4)
        elif text in('isb','dsb ish','tlbi vmalle1','dsb nshnxs'):
            trace.append(dict(pc=pc,kind='maintenance',operation=text));u.reg_write(reg('pc'),pc+4)
    def memory(u,kind,address,width,value,ctx):
        pc=u.reg_read(reg('pc'));q=bytes(u.mem_read(address,width))if kind==unicorn.UC_MEM_READ else(value&((1<<(width*8))-1)).to_bytes(width,'little')
        effects.append(['r'if kind==unicorn.UC_MEM_READ else'w',pc,address,q.hex()])
    u.hook_add(unicorn.UC_HOOK_CODE,instruction);u.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,memory)
    u.emu_start(initial['pc'],0,count=10000)
    frame=dict(x=[u.reg_read(reg('x'+str(i)))for i in range(31)],q=[u.reg_read(reg('q'+str(i))).to_bytes(16,'little')for i in range(32)],
        sp=u.reg_read(reg('sp')),pc=u.reg_read(reg('pc')),nzcv=u.reg_read(reg('nzcv'))>>28)
    assert frame['pc']==boundary
    result=dict(frame=frame,physical=physical_buffer[:],stack=stack_buffer[:],registers=regs,trace=trace,visited=visited,effects=effects,mappings=mappings)
    del u;physical_buffer.close();stack_buffer.close();return result
