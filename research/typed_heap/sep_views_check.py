"""Only new fixed-view paths: lifted target, raw A64 and readable C."""
import argparse,copy,ctypes as C,gzip,json
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import arm64_const as A
import sep_views as m
s=m.s

def persistent(state):return{a:v for a,v in state.memory.items()if not m.STACK<=a<m.STACK+0x8000}
def ordered(state):return[r for r in state.trace if not m.STACK<=r['address']<m.STACK+0x8000]
def ordered_bytes(trace):
    return[(r['op'],r['pc'],r['address']+j,b)for r in trace
           for j,b in enumerate(r['value'].to_bytes(r['width'],'little'))]

def original(initial,code,sites,expected,expected_state):
    state,frame=initial;bus=s.Bus(state);arch=s.Architecture(state,sites,m.KEYS)
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    pages={a&~0xfff for a in code}|{a&~0xfff for a in state.memory}|{expected.pc&~0xfff}
    for page in pages:uc.mem_map(page,4096)
    for pc,data in code.items():uc.mem_write(pc,data)
    regs=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    count=0
    def instruction(u,pc,n,user):
        nonlocal count
        if pc==expected.pc:u.emu_stop();return
        count+=1
        if pc not in sites:return
        word,op=sites[pc]
        value=arch.operation(pc,word,u.reg_read(regs[30]),u.reg_read(A.UC_ARM64_REG_SP))
        if op=='retab':u.reg_write(A.UC_ARM64_REG_PC,value)
        else:u.reg_write(regs[30],value);u.reg_write(A.UC_ARM64_REG_PC,pc+4)
    def read(u,kind,a,n,value,user):
        bus.pc=u.reg_read(A.UC_ARM64_REG_PC);u.mem_write(a,bus.read(a,n))
    def write(u,kind,a,n,value,user):
        bus.pc=u.reg_read(A.UC_ARM64_REG_PC);bus.write(a,(value&((1<<(8*n))-1)).to_bytes(n,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    for reg,value in zip(regs,frame.x):uc.reg_write(reg,value)
    uc.reg_write(A.UC_ARM64_REG_SP,frame.sp);uc.reg_write(A.UC_ARM64_REG_PSTATE,frame.nzcv<<28|4)
    for j in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+j,int.from_bytes(bytes(frame.q[j]),'little'))
    uc.emu_start(frame.pc,0,count=1000000)
    assert[uc.reg_read(r)for r in regs]==list(expected.x),('all GPR',count,hex(uc.reg_read(A.UC_ARM64_REG_PC)),[(j,hex(uc.reg_read(r)),hex(expected.x[j]))for j,r in enumerate(regs)if uc.reg_read(r)!=expected.x[j]])
    assert uc.reg_read(A.UC_ARM64_REG_PC)==expected.pc
    assert uc.reg_read(A.UC_ARM64_REG_SP)==expected.sp
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==expected.nzcv
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+j).to_bytes(16,'little')for j in range(32))==bytes(expected.q)
    assert state.memory==expected_state.memory,'all RAM'
    assert ordered_bytes(state.trace)==ordered_bytes(expected_state.trace),'ordered bytes including paired stack loads'
    # Missing-read cases stop immediately before that raw LDR so the raw
    # engine cannot commit a faulting load's destination after emu_stop.
    if expected.error:
        word=int.from_bytes(code[expected.pc],'little')
        assert expected.error==1 and word>>22&1
        base=uc.reg_read(regs[word>>5&31])
        offset=uc.reg_read(regs[word>>16&31]) if expected.pc==m.B+0x872EF20 else ((word>>10)&4095)*(1<<(word>>30))
        assert base+offset==expected.detail
        try:state.load(expected.detail,1<<(word>>30),expected.pc)
        except s.NeedInput:pass
        else:raise AssertionError('raw LDR must lack its actual source bytes')
    return count

def restore(path,source,abi):
    with gzip.open(path,'rt')as f:saved=json.load(f)
    if saved.get('LAB')!='fresh pre-ingestion fixed-view component ABI':
        raise ValueError('only this fresh component lifecycle can be restored')
    state=s.State(source=source,trace=saved['trace'])
    for b in saved['memory']:
        a=int(b['address'],16);state.memory.update((a+j,v)for j,v in enumerate(bytes.fromhex(b['data_hex'])))
    return saved,state

def check(q,kernel=m.DEFAULT_KERNEL):
    out=q/'sep-typed-views';artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts'
    if(out/'dlut-real-stores.json.gz').exists():source=json.loads((out/'source.json').read_text())
    else:source=m.build(kernel,artifacts,out)
    abi=s.load_abi(artifacts);rows=[]
    words=[w for f in source['functions']for w in f['words']]
    code={int(w[0],16):bytes.fromhex(w[1])for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])for w in words if w[2]in('pacibsp','retab')}
    def phase(name,state,entry,args,mode,stop=m.RETURN):
        checkpoint=out/(name+'.json.gz')
        if checkpoint.exists():
            saved,state=restore(checkpoint,source,abi)
            if saved.get('check',{}).get('status')=='PASS':
                rows.append(saved['check']);return state
        frame=abi.Frame();frame.x[:]=[0xABCD000000000000+j for j in range(31)]
        frame.x[:len(args)]=args;frame.x[30]=m.RETURN;frame.pc=entry;frame.sp=m.SP;frame.nzcv=9
        C.memset(C.addressof(frame.q),0xBC,C.sizeof(frame.q))
        initial=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame)));reference=copy.deepcopy(state)
        bus=s.Bus(state);arch=s.Architecture(state,sites,m.KEYS)
        machine=abi.Native(bus,arch,frame,out/'map/map.so');machine.run(stop)
        need=bus.required if frame.error==1 else None
        assert frame.error in(0,1),s.snapshot(frame)
        assert frame.error or frame.pc==stop
        count=original(initial,code,sites,frame,state)
        result=m.readable(reference,mode,args,out/'sep_views.so')
        assert result['status']in(0,1),'unimplemented C branch cannot pass'
        assert result['required']==need,(result,need)
        assert bool(result['status'])==(not bool(need))
        assert persistent(reference)==persistent(state),'C persistent RAM'
        assert ordered(reference)==ordered(state),'C ordered persistent reads/writes'
        row=dict(name=name,status='PASS',new_original_instructions=count,entry=hex(entry),stop=hex(frame.pc),
            required=need,all_Frame_RAM_ordered_accesses_equal=True,readable_C_persistent_RAM_ordered_accesses_equal=True)
        rows.append(row)
        s.save(checkpoint,frame,state,dict(check=row,initial_frame=s.snapshot(initial[1]),LAB='fresh pre-ingestion fixed-view component ABI',
            software_LAB_keys={k:list(map(hex,v))for k,v in m.KEYS.items()}))
        (out/'checks.json').write_text(json.dumps(dict(status='RUNNING',paths=rows),indent=2)+'\n')
        return state
    state=m.fresh(source)
    state=phase('dlut-real-stores',state,m.DLUT_ENTRY,[0x12345678,0,0,0,0,0],0,m.DLUT_END)
    after_dlut=copy.deepcopy(state)
    for a,name,flags,size in m.VIEWS:
        state=phase('parse-'+hex(a-m.B)[2:],state,m.COPY,[1,a,a+0x40,m.COUNT,0,0],1)
        actual_flags=int.from_bytes(bytes(state.memory[a+0x28+j]for j in range(4)),'little')
        actual_size=int.from_bytes(bytes(state.memory[a+0x2c+j]for j in range(4)),'little')
        assert actual_flags==flags|0x8000 and actual_size&0xffffff==size
        assert not any(a+j in state.memory for j in range(16)),'zone/stats remain absent'
    a=m.VIEWS[0][0]
    missing_flags=copy.deepcopy(after_dlut)
    for j in range(4):del missing_flags.memory[a+0x28+j]
    phase('missing-declaration-flags',missing_flags,m.COPY,[1,a,a+0x40,m.COUNT,0,0],1)
    missing_index=copy.deepcopy(after_dlut)
    del missing_index.memory[m.DLUT+1]
    phase('missing-produced-dlut',missing_index,m.COPY,[1,a,a+0x40,m.COUNT,0,0],1)
    # The historical name above omitted slot 1; size 24 actually consumes
    # ceil(24/16)=2. Preserve that passed unchanged-input case as an unused
    # byte check, and add the actual missing-source case independently.
    rows[-1]['interpretation']='omitted slot 1 is unused by size 24; parser correctly returns'
    missing_required=copy.deepcopy(after_dlut)
    del missing_required.memory[m.DLUT+2]
    phase('missing-required-dlut',missing_required,m.COPY,[1,a,a+0x40,m.COUNT,0,0],1)
    assert rows[-1]['required']['address']==m.DLUT+2
    report=dict(status='PASS',paths=rows,new_original_instructions=sum(r['new_original_instructions']for r in rows),
        declaration_scope='fresh pre-ingestion ABI only; never applied to old SEP/ANE Frames',
        produced=[dict(address=hex(a),name=name,flags=hex(int.from_bytes(bytes(state.memory[a+0x28+j]for j in range(4)),'little')),
            size_and_index=hex(int.from_bytes(bytes(state.memory[a+0x2c+j]for j in range(4)),'little')))for a,name,_,_ in m.VIEWS],
        zone_statistics_not_produced=True,startup_or_zone_creation_completed=False,
        next='real scratch allocation, section walk/sort and zone creation before assign_zone_fixed; common mem_size/zone_submaps still required')
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,required=True)
    p.add_argument('--kernel',type=Path,default=m.DEFAULT_KERNEL);check(**vars(p.parse_args()))
