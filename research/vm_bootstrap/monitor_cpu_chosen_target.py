"""Run arm_init continuously from COPY through PE and the libsptm publication."""
from contextlib import closing

import monitor_platform_clock_check as check
from monitor_cpu_pe import BASE,cold_platform

ROOT=check.OUT/'ap-helper'
START=BASE+0x8703088
EPILOGUE=BASE+0x87031f4
TAIL=BASE+0x8701bac
CONFIG=BASE+0x7ad53f4
FACTOR=BASE+0xab3f6d0
CPU=BASE+0xab4c630
CALLER=BASE+0x814f818
OUTPUTS=((0x7ad549c,4),(0xaba43b0,128),(0xaba4464,8),(0xaba446c,4))


def binding(kernel):
    words,decoded=check.code(kernel)
    caller,ops=check.join.bind(kernel)
    words.update(caller)
    decoded.update(ops)
    cs=check.model.Cs(check.model.CS_ARCH_ARM64,check.model.CS_MODE_ARM)
    for pc in (*range(START,BASE+0x8703210,4),*range(TAIL,BASE+0x8701cfc,4),
               *range(check.ap.COPY_END,check.join.CALL,4)):
        words[pc]=kernel.word(pc)[0]
        op=next(cs.disasm(words[pc],pc))
        decoded[pc]=op.mnemonic,op.op_str
    assert decoded[BASE+0x870320c]==('b','#'+hex(TAIL))
    assert decoded[CALLER+8]==('bl','#'+hex(check.pe.ENTRY))
    return words,decoded


def prepare():
    ap,model,join,pe=check.ap,check.model,check.join,check.pe
    kernel=ap.KC(join.KERNEL)
    case=model.load(join.ROOT/'exit/input.json.gz')
    tree,markers=model.projected_file(case)
    instructions=binding(kernel)
    with closing(model.LoaderBacking(case['plan'])) as reader:
        ram=join.exits(case,'target',reader)
        arg=join.inputs(kernel,ram)
        pe.declare_inputs(kernel,arg)
        root,capacity=ram.tree,ram.length
    # COPY, the inlined BootCpuData initializer, the PE call and libsptm
    # share one register file and one memory image. Only COPY has an ABI.
    arg,_=check.declare(kernel,arg)
    arg.update(ap.abi(arg,ap.COPY),return_sentinel=join.CALL+8)
    for address,n in ((BASE+0x70af8e0,80),(BASE+0x8701790,32),(CONFIG,4),(FACTOR,4),
                      (CPU,0x430),(BASE+0x700e7f0,16)):
        data,_=model.section(kernel,address,n)
        if address==CONFIG: assert data==bytes(4)
        if address==FACTOR: assert int.from_bytes(data,'little')==1
        pe._admit(arg,address,data)
    pe._admit(arg,check.dt.GUARD,bytes(cold_platform().guard))
    pe._admit(arg,model.CURSOR,b'\xcc'*8)
    pe._admit(arg,model.TARGET,b'\xcc'*48)
    for offset,n in OUTPUTS:
        data,_=model.section(kernel,BASE+offset,n)
        assert not any(data),('nonzero cold declaration',hex(offset))
        pe._admit(arg,BASE+offset,data)
    assert len(tree)<=capacity
    pe._admit(arg,root,tree)
    return kernel,arg,instructions,root,capacity,tree,markers


def original():
    ap,model,join,pe=check.ap,check.model,check.join,check.pe
    _,arg,instructions,root,capacity,tree,markers=prepare()
    guest=check.dt.original(arg,*instructions)
    assert not guest['status'] and guest['stop']==join.CALL+8, (
        'arm_init',hex(guest['stop']),guest['strict'][:1],guest['instructions'])
    assert not guest['pending'] and not guest['architecture_events']
    assert guest['frame']['sp']==ap.SP and guest['frame']['x'][30]==join.CALL+8
    assert guest['frame']['x'][0]==0
    trace=guest['trace']
    boundaries=[pe.ENTRY,check.clock.ENTRY,model.START,START,EPILOGUE,TAIL,join.CALL]
    indices=[trace.index(pc) for pc in boundaries]
    assert indices==sorted(indices) and all(trace.count(pc)==1 for pc in boundaries)
    assert trace[0]==ap.COPY and trace[indices[6]-1]==BASE+0x8701c9c
    assert trace.index(ap.COPY_END)<trace.index(CALLER)==indices[0]-3
    cells=ap.memory(guest['blocks'])
    def read(a,n):
        return bytes(cells[a+i] for i in range(n))
    assert read(root,len(tree))==tree
    beats=join.beats(guest['accesses'])
    name_index=next(i for i,(_,pc,*_) in enumerate(beats) if pc==model.START)
    # Only the first eight bytes of the SoC record alias the search cursor.
    # Recover its pre-name value from the original writes, without replaying
    # the clock separately or supplying a post-clock frame.
    cursor=bytearray(b'\xcc'*8)
    for op,_,address,n,data in beats[:name_index]:
        if op=='w' and model.CURSOR<=address<model.CURSOR+8:
            off=address-model.CURSOR
            assert off+n<=8
            cursor[off:off+n]=bytes.fromhex(data)
    soc=bytes(cursor)+read(model.CURSOR+8,56)
    dt_end=next(i for i,(_,pc,*_) in enumerate(guest['accesses']) if pc==BASE+0x8702f5c)
    names_begin=next(i for i,(_,pc,*_) in enumerate(guest['accesses']) if pc==model.START)
    chosen,=[int.from_bytes(bytes.fromhex(data),'little') for op,pc,_,_,data in guest['accesses']
             if op=='r' and pc==BASE+0x87030a4]
    # After the two name copies the next public read belongs to the
    # /chosen lookup. All internal stack slots stay inside the original ABI.
    end=next(i for i,(_,pc,*_) in enumerate(beats) if pc==BASE+0x8703084)
    tail_index=next(i for i,(_,pc,*_) in enumerate(beats) if pc==BASE+0x8701bc8)
    events=beats[end+1:tail_index]
    lib_index=next(i for i,(_,pc,*_) in enumerate(beats) if pc==BASE+0x87268bc)
    config=beats[tail_index:lib_index]
    lib_events=beats[lib_index:]
    reads,stores=join.field_trace(lib_events,ap.SPTM_COPY+0xd0)
    join.coverage(reads,stores)
    # Parser internals have their own comparison to public bootargs.c.
    # Include the three actual BootArgs pointer loads and all root accesses.
    root_start=next(i for i,(_,pc,*_) in enumerate(config) if pc==BASE+0x8700a7c)
    outer=[row for row in config[:root_start] if TAIL<=row[1]<BASE+0x8701cfc]
    outer+=config[root_start:]
    assert trace.count(BASE+0x870136c)==3
    restored=[guest['frame']['x'][i] for i in (24,23,22,21,20,19,29)]+[join.CALL]
    assert restored[3:6]==[BASE+0xab28000,ap.SPTM_COPY,ap.BOOT_COPY]
    assert read(ap.B+0x7a65650,8)==ap.BOOT_COPY.to_bytes(8,'little')
    assert read(ap.B+0x7ad54b0,8)==ap.SPTM_COPY.to_bytes(8,'little')
    writes=[any(mode=='w' and BASE+a<=address<BASE+a+n for mode,_,address,_,_ in events)
            for a,n in OUTPUTS]
    assert all(root<=address and address+n<=root+len(tree)
               for op,_,address,n,_ in beats if op=='r' and root<=address<root+capacity)
    return dict(words=guest['instructions'],chosen_words=indices[4]-indices[3],node=chosen,
                copy_words=trace.index(ap.COPY_END),cpu_words=trace.index(CALLER)-trace.index(ap.COPY_END),
                cpu=read(CPU,0x430),boot=read(ap.BOOT_COPY,0x480),args=read(ap.SPTM_COPY,0x188),
                pe_words=indices[6]-indices[0],lib_words=len(trace)-indices[6],lib_events=lib_events,
                published_config={i:cells[join.CONFIG+i] for i in join.COPIED|{0}},
                tail_words=indices[6]-indices[5],tail_events=outer,restored=restored,
                config=read(CONFIG,4),factor=read(FACTOR,4),caller_sp=guest['frame']['sp'],
                returned_to=join.CALL,stop=guest['stop'],root_property_found=BASE+0x8701cf4 in trace,
                clock_accesses=names_begin-dt_end-1,name_events=beats[name_index:end+1],soc=soc,
                epilogue_words=indices[5]-indices[4],clock_words=indices[2]-indices[1],
                name_words=indices[3]-indices[2],tree_bytes=len(tree),markers=markers,
                clock=read(check.clock.CLOCK,200),names=read(model.TARGET,48),
                cursor=read(model.CURSOR,8),published=writes,events=events,
                outputs=[read(BASE+a,n) for a,n in OUTPUTS],stack_restored=True)


if __name__=='__main__':
    result=original()
    print('PE_RETURN',result['words'],result['tail_words'],len(result['tail_events']),
          result['root_property_found'],result['published'],flush=True)
