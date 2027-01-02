"""Original words, own system-operation decode/model and independent PA walk."""
import copy,ctypes as C,mmap
import unicorn
from unicorn import arm64_const as A
from research.sptm.owner_pac import qarma
B=0xfffffff027000000

def original(physical,stack,initial,abi,bank,gstate,stack_banks,kb,words,boundary):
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
    bank=copy.deepcopy(bank);gstate=copy.deepcopy(gstate);banks=copy.deepcopy(stack_banks)
    trace=[];visited=[];effects=[];view=None
    def instruction(u,pc,size,ctx):
        nonlocal view
        if pc==boundary:u.emu_stop();return
        word,text=words[pc-B];assert bytes(u.mem_read(pc,4))==word.to_bytes(4,'little')
        visited.append(pc)
        encoding=((word>>19)&3,(word>>16)&7,(word>>12)&15,(word>>8)&15,(word>>5)&7)
        if text=='pacibsp':
            value=qarma.sign_canonical48(u.reg_read(reg('x30')),u.reg_read(reg('sp')),
                kb['key_lo'],kb['key_hi'],algorithm=kb['algorithm'],version=kb['version'])
            u.reg_write(reg('x30'),value);u.reg_write(reg('pc'),pc+4)
        elif word&0xfff00000==0xd5100000:
            value=u.reg_read(reg('x'+str(word&31)))
            if encoding==(3,6,15,1,6):
                bank['sprr_pperm_el1']=value
                el=[0,5,4,6,0,5,4,0,0,1,4,6,0,5,4,6];gl=[0,0,0,0,5,5,5,5,4,4,4,4,6,6,6,6]
                view=[]
                for i in range(16):
                    k=(value>>(4*i))&15;v=(bank['sprr_uperm_el0']>>(4*i))&15
                    view.append(dict(index=i,el_kernel=el[k],el_user=el[v],gl_kernel=gl[k],gl_user=gl[v]))
            elif encoding==(3,6,15,1,0):bank['sprr_config_el1']=value
            else:raise AssertionError(encoding)
            trace.append(dict(pc=pc,kind='register',encoding=encoding,value=value));u.reg_write(reg('pc'),pc+4)
        elif word==0xd50040bf:
            # Unicorn's own SPSel state is not used for custom world banks.
            banks['sp_banks']['SP_EL1']=u.reg_read(reg('sp'));banks['pstate_sp']=0
            u.reg_write(reg('sp'),banks['sp_banks']['SP_EL0']);gstate['physical_pstate']&=~1
            trace.append(dict(pc=pc,kind='spsel',value=0));u.reg_write(reg('pc'),pc+4)
        elif word==0xd500409f:
            gstate['physical_pstate']&=~(1<<22);trace.append(dict(pc=pc,kind='pan',value=0));u.reg_write(reg('pc'),pc+4)
        elif word in(0xd508871f,0xd5033b9f,0xd508751f,0xd5033fdf):
            trace.append(dict(pc=pc,kind='maintenance',operation=text));u.reg_write(reg('pc'),pc+4)
    def memory(u,kind,address,width,value,ctx):
        pc=u.reg_read(reg('pc'))
        data=bytes(u.mem_read(address,width))if kind==unicorn.UC_MEM_READ else(value&((1<<(width*8))-1)).to_bytes(width,'little')
        effects.append(['r'if kind==unicorn.UC_MEM_READ else'w',pc,address,data.hex()])
    u.hook_add(unicorn.UC_HOOK_CODE,instruction);u.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,memory)
    u.emu_start(initial['pc'],0,count=100)
    frame=dict(x=[u.reg_read(reg('x'+str(i)))for i in range(31)],
        q=[u.reg_read(reg('q'+str(i))).to_bytes(16,'little')for i in range(32)],sp=u.reg_read(reg('sp')),
        pc=u.reg_read(reg('pc')),nzcv=u.reg_read(reg('nzcv'))>>28)
    assert frame['pc']==boundary
    banks['sp_banks']['SP_EL0']=frame['sp'];gstate['worlds']['SPTM']['sp_el0']=frame['sp']
    result=dict(physical=physical_buffer[:],stack=stack_buffer[:],frame=frame,trace=trace,bank=bank,gstate=gstate,
        banks=banks,view=view,visited=visited,effects=effects,mappings=mappings)
    del u;physical_buffer.close();stack_buffer.close();return result
