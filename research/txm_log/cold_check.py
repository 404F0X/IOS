"""21G101 TXM entry and two allocations on the saved SPTM region table."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import unicorn as uc
from unicorn import arm64_const as arm
import start_check as log

sys.path.insert(0,str(log.HERE.parent/'vm_bootstrap'))
import monitor_log_handoff_check as handoff
from monitor_image_catalog_check import load, write
from sptm_loader_backing import LoaderBacking

U,I,Y=log.U,log.I,log.Y
PAGE=0x4000
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,I,C.POINTER(U))


class Cold(C.Structure):
    _fields_=[('log',log.State),('extra',U),('table',U),('diagnostic',U),('detail',U),
              ('pages',U*34),('queries',U*2),('results',U*2),('entries',I),('stop',I),
              ('page_count',I),('query_count',I),('table_bytes',I),
              ('started',Y),('config',Y*0x90)]


def build(tmp,extra_units=()):
    so=Path(tmp)/'cold.so'
    if 'monitor_start.c' in extra_units and 'records.c' not in extra_units:
        extra_units=(*extra_units,'records.c')
    if 'boot_input.c' in extra_units:
        for source in ('command.c','../vm_bootstrap/monitor_image_catalog.c'):
            if source not in extra_units:
                extra_units=(*extra_units,source)
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-fPIC','-shared',
                    str(log.HERE/'start.c'),str(log.HERE/'cold.c'),
                    *[str(log.HERE/name) for name in extra_units],'-o',str(so)],check=True)
    fn=C.CDLL(str(so)).txm_cold_start
    fn.argtypes=[C.POINTER(Cold),C.c_void_p,Read,C.c_void_p,C.c_void_p,C.c_void_p,C.c_size_t]
    return fn


def allocation(ram,case,used_pages=0):
    # Select storage in the source AVAILABLE region. The exact choice of the
    # first physical page is a fixture input, not an observed TXM argument.
    p=case['source_top_constraint']+used_pages*PAGE
    (mapped,)=[v+p-a for a,v,n in ram.rows if v and a<=p and p+0x84000<=a+n*PAGE]
    assert ram.pa(mapped,0x84000)==p
    return p,mapped


def run(fn,case,ram,raw,parsed,*,entries,version=3,started=0,prior_table=0,
        list_count=0,features=0,unmapped=False,tree_bytes=None,consumer=None,shared=None,
        records=None,used_pages=0,page_calls=None,input_provider=None):
    image=int.from_bytes(ram.read(ram.header+32,8),'little')-PAGE
    assert ram.pa(image+PAGE,4)==next(
        r['base'] for r in case['plan']['rows'] if r['name']=='TXM-ro')
    arena,backing=allocation(ram,case,used_pages)
    if unmapped:
        arena=case['fields']['phys_base']+case['fields']['mem_size']
    # Recover both referenced fields directly from the phase's own RAM.
    if shared is not None:
        assert len(shared)==0x90
        version, count_at, rows_at=struct.unpack_from('<I4xQQ',shared)
    else:
        count_at=case['barrier_image_base']+0xa5a58
        rows_at=count_at+8
    count=int.from_bytes(ram.read(count_at,4),'little')
    assert count==len(ram.rows)
    table_end=rows_at+24*count
    u=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM)
    u.ctl_set_cpu_model(arm.UC_CPU_ARM64_MAX)
    for seg in parsed['segments']:
        va=image+int(seg['vmaddr'],16)-log.B
        u.mem_map(va,seg['vmsize'])
        u.mem_write(va,ram.read(va,seg['vmsize']))
    start=count_at&-PAGE
    assert table_end<=start+PAGE
    u.mem_map(start,PAGE)
    u.mem_write(count_at,ram.read(count_at,table_end-count_at))
    boot=bytearray(0xf8)
    struct.pack_into('<IIQQQ',boot,8,list_count,entries,ram.tree,ram.length,features)
    struct.pack_into('<Q',boot,0x30,arena)
    struct.pack_into('<Q',boot,0x40,log.BOOT+0x800)
    struct.pack_into('<QQ',boot,0x58,log.ARGS,0x6162636465666768)
    # Distinct source bytes expose selective member copies and padding.
    if shared is None:
        boot[0x68:]=bytes((i+7)&255 for i in range(0x90))
        struct.pack_into('<I',boot,0x68,version)
        struct.pack_into('<QQ',boot,0x70,count_at,rows_at)
    else:
        boot[0x68:]=shared
    if input_provider is not None:
        input_provider(u,boot)
    u.mem_map(log.BOOT,0x8000)
    u.mem_write(log.BOOT,bytes(boot))
    u.mem_map(log.STACK-0x8000,0x8000)
    if tree_bytes is not None:
        assert 0<len(tree_bytes)<=ram.length
        u.mem_map(ram.tree,(len(tree_bytes)+PAGE-1)&-PAGE)
        u.mem_write(ram.tree,tree_bytes)
    room=max(0xc000,((entries*8+PAGE-1)&-PAGE)+PAGE) if entries<0x10000 else 0xc000
    if records is not None:
        assert list_count and not unmapped
        room+=list_count*PAGE
        records.prepare(u,boot,backing,room,ram)
    data=(Y*(log.N+room)).from_buffer_copy(b'\xa5'*(log.N+room))
    u.mem_map(backing,len(data))
    u.mem_write(backing,bytes(data))
    s=Cold(started=started,table=prior_table)
    if started:
        u.mem_write(image+0x10429,bytes([started]))
    if prior_table:
        u.mem_write(image+0x10438,struct.pack('<Q',prior_table))
    u.reg_write(arm.UC_ARM64_REG_X0,log.BOOT)
    u.reg_write(arm.UC_ARM64_REG_SP,log.STACK)
    for i in range(19,27):
        u.reg_write(arm.UC_ARM64_REG_X0+i,0x9800+i)
    u.reg_write(arm.UC_ARM64_REG_FP,0x9829)
    u.reg_write(arm.UC_ARM64_REG_LR,0x9830)
    seen,requests,queries,actual_reads,model_reads=set(),[],[],[],[]
    retired=0
    stops={0x209b4,0x20bdc,0x20808,0x20894}
    def read_row(m,access,a,width,value,_):
        assert count_at<=a and a+width<=table_end
        actual_reads.append((a,width))
    def hook(m,pc,n,_):
        nonlocal retired
        off=pc-image
        if off in stops or (records is not None and off==records.boundary):
            m.emu_stop()
            return
        if off==0x215fc and page_calls is None:
            requests.append(m.reg_read(arm.UC_ARM64_REG_X0))
            m.reg_write(arm.UC_ARM64_REG_PC,m.reg_read(arm.UC_ARM64_REG_LR))
            return
        if off==0x58058 and page_calls is not None:
            # Run both wrappers. Record the external request only, leaving
            # monitor state outside this synchronous caller projection.
            args=tuple(m.reg_read(arm.UC_ARM64_REG_X0+i) for i in range(4))
            lr=m.reg_read(arm.UC_ARM64_REG_LR)
            assert lr==image+0x222ac and args[3]==0
            assert m.reg_read(arm.UC_ARM64_REG_X16)==0x100000003
            page_calls.append((lr-image,*args))
            requests.append(args[0])
            m.reg_write(arm.UC_ARM64_REG_PC,lr)
            return
        if off==0x42218:
            queries.append(m.reg_read(arm.UC_ARM64_REG_X0))
        if off not in seen:
            assert bytes(m.mem_read(pc,4))==log.read_va(raw,parsed,log.B+off,4)
            seen.add(off)
        retired+=1
    u.hook_add(uc.UC_HOOK_MEM_READ,read_row,begin=start,end=start+PAGE-1)
    u.hook_add(uc.UC_HOOK_CODE,hook)
    try:
        u.emu_start(image+0x2077c,image+0x20894,count=150000)
    except uc.UcError as err:
        raise RuntimeError((hex(u.reg_read(arm.UC_ARM64_REG_PC)-image),requests,queries)) from err

    @Read
    def read(_,addr,width,out):
        if not count_at<=addr<=table_end-width: return 0
        model_reads.append((addr,width))
        out[0]=int.from_bytes(ram.read(addr,width),'little')
        return 1

    rc=fn(C.byref(s),bytes(boot),read,None,data,C.byref(data,log.N),room)
    stop=u.reg_read(arm.UC_ARM64_REG_PC)-image
    assert rc==0 and stop==s.stop,(rc,hex(stop),hex(s.stop),queries,requests)
    assert requests==list(s.pages[:s.page_count]) and queries==list(s.queries[:s.query_count])
    assert actual_reads==model_reads,(actual_reads,model_reads)
    assert bytes(u.mem_read(image+0x12500,0x90))==bytes(s.config)
    assert bytes(u.mem_read(backing,len(data)))==bytes(data)
    def get(off,n=8):
        return int.from_bytes(u.mem_read(image+off,n),'little')
    for k,(off,kind) in log.FIELDS.items():
        assert get(off,C.sizeof(kind))==getattr(s.log,k),(k,hex(get(off,C.sizeof(kind))),getattr(s.log,k))
    assert (get(0x10678),get(0x10438),get(0x10430,4))==(s.extra,s.table,s.entries)
    if stop in (0x209b4,0x20bdc):
        assert u.reg_read(arm.UC_ARM64_REG_X0)==s.diagnostic+(image if stop==0x209b4 else 0)
        if s.diagnostic==0xf2:
            assert u.reg_read(arm.UC_ARM64_REG_X1)==s.detail
    else:
        sp=log.STACK-0x80
        assert u.reg_read(arm.UC_ARM64_REG_SP)==sp and u.reg_read(arm.UC_ARM64_REG_FP)==sp+0x70
        assert u.reg_read(arm.UC_ARM64_REG_X19)==log.BOOT
        assert u.reg_read(arm.UC_ARM64_REG_X21)==struct.unpack_from('<Q',boot,0x40)[0]
        assert u.reg_read(arm.UC_ARM64_REG_X22)==list_count
        assert struct.unpack('<8Q',u.mem_read(sp+0x30,64))==tuple(0x9800+j for j in range(26,18,-1))
        if stop==0x20894:
            assert s.log.base==backing and s.table==backing+log.N and s.entries==entries
            assert s.log.allocated==log.N+s.table_bytes and s.log.cursor==arena+s.log.allocated
            assert get(0x10438)==s.results[1]
    result=dict(entry=hex(image+0x2077c),stop=hex(stop),diagnostic=hex(s.diagnostic),
                detail=s.detail,retired=retired,unique=len(seen),version=version,requested=entries,
                entries=s.entries,bytes=s.table_bytes,table=hex(s.table),arena=hex(arena),
                cursor=hex(s.log.cursor),allocated=s.log.allocated,log=hex(s.log.base),
                completed=s.log.completed,external_page_requests=list(map(hex,requests)),
                lookups=list(zip(map(hex,queries),map(hex,s.results))),row_reads=list(actual_reads),
                compared_bytes=len(data),known_tree_bytes=len(tree_bytes or b''))
    if records is not None:
        assert stop==0x20808
        stops.remove(stop)
        before=retired
        result['records']=records.compare(u,image,s,bytes(boot),data,read,requests,queries)
        assert actual_reads==model_reads
        result['records']['instructions']=retired-before
        result['records']['row_reads']=len(actual_reads)
    if consumer is not None:
        assert s.stop==0x20894
        stops.remove(s.stop)
        before=retired
        prior_reads=len(actual_reads)
        extra=(read,queries,requests) if page_calls is not None else ()
        result['consumer']=consumer(u,image,s,data,tree_bytes,*extra)
        assert actual_reads==model_reads
        result['consumer']['instructions']=retired-before
        result['consumer']['row_reads']=actual_reads[prior_reads:]
    return result,seen


def main():
    root=handoff.ROOT
    case=load(root/'input.json.gz')
    raw,parsed=log.target(case['plan']['images']['TXM']['path'])
    sources={'target':load(root/'phase/target.json.gz'),
             'C':load(root/'C-v1/C.json.gz')['stages'][-1]}
    samples={'single':dict(entries=1,version=2),
             'one-page':dict(entries=2048),'two-pages':dict(entries=2049,features=1<<48),
             'largest':dict(entries=65535),'zero':dict(entries=0),
             'limit':dict(entries=65536),'already-started':dict(entries=1,started=1),
             'existing-table':dict(entries=1,prior_table=0x90000),
             'no-row':dict(entries=1,unmapped=True),'list':dict(entries=1,list_count=1)}
    results={}
    words=set()
    with tempfile.TemporaryDirectory() as tmp:
        fn=build(tmp)
        for actor,saved in sources.items():
            with closing(LoaderBacking(case['plan'])) as reader:
                ram=handoff.Phase(case,saved,reader)
                out=results[actor]={}
                for name,opts in samples.items():
                    if actor=='C' and name not in ('single','two-pages'): continue
                    row,seen=run(fn,case,ram,raw,parsed,**opts)
                    out[name]=row
                    words.update(seen)
                    if actor=='C': assert row==results['target'][name]
                    print(actor,name,row['stop'],row['retired'],row['bytes'],row['lookups'],flush=True)
    folder=handoff.LIVE/'txm-cold'
    folder.mkdir(exist_ok=True)
    report=dict(status='PASS_TXM_COLD',source=str(root),actors=results,
                external=['215fc page service','entry arguments and arena choice'],
                words={hex(i):log.read_va(raw,parsed,log.B+i,4).hex() for i in sorted(words)})
    write(folder/'checks.json',report)
    print(report['status'],len(words))


if __name__=='__main__':
    main()
