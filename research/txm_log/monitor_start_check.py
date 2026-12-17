"""C snapshot composition with only physical byte reads exposed to the caller."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import struct
import tempfile

import cold_check as cold
from cold_check import U,I,Y,log,load,write,handoff,LoaderBacking
from boot_input_check import MonitorReport,MonitorRead,ROOT
from model_bus_check import Result as Model
from monitor_ap_input_check import ROOT as EXIT

CALLER=handoff.LIVE/'monitor-caller'


class Options(C.Structure):
    _fields_=[(k,U) for k in ('monitor','args','count_pa','rows_pa','features','extra','list')]+[
        ('records',I),('entries',I)]


class Run(C.Structure):
    _fields_=[('input',Y*0xf8),('inventory',MonitorReport),('cold',cold.Cold),('model',Model)]+[
        (k,U) for k in ('rows','reads','bytes','missing','width')]+[
        ('stage',I),('memory_status',I),('component_status',C.c_int)]


def anchors(base,record):
    def locate(offset):
        pa,={a['PA'] for a in record['translated_accesses']
             if a['VA']==base+offset and a['mode']=='r'}
        return pa
    return locate(0xa5a58),locate(0xa5a60)


def install(phase,actor):
    suffix='target.json.gz' if actor=='target' else 'C-v1/C.json.gz'
    if phase=='caller':
        source=Path(load(CALLER/'checks.json')['actors'][actor]['source']['source'])
        assert source.as_posix().endswith('/'+suffix)
        case=load(handoff.ROOT/'input.json.gz')
        saved=load(source)
        record=load(CALLER/f'args-{actor}.json')
    elif phase=='constructor':
        case=load(ROOT/'input.json.gz')
        saved=record=load(ROOT/suffix)
    else:
        case=load(EXIT/'exit/input.json.gz')
        saved=load(EXIT/'exit'/suffix)
        record=load(EXIT/'constructor'/suffix)
    base=case['barrier_image_base']
    count_pa,rows_pa=anchors(base,record)
    args=base+0xa5018
    if phase=='exit':
        args=saved['frame' if actor=='target' else 'final_state']['x'][2]
    backing=LoaderBacking(case['plan'])
    try:
        for item in saved['overlays']:
            backing.write(item['address'],bytes.fromhex(item['data']))
        retired=0
        if phase=='caller':
            for stage in (record,load(CALLER/f'shared-{actor}.json')):
                for row,path in zip(stage['accesses'],stage['translated_accesses'],strict=True):
                    mode,pc,va,width,encoded=row
                    assert (mode,pc,va,width)==tuple(path[k] for k in ('mode','pc','VA','bytes'))
                    if mode=='w':
                        raw=bytes.fromhex(encoded)
                        assert len(raw)==width
                        backing.write(path['PA'],raw)
                        retired+=1
        return backing,Options(base,args,count_pa,rows_pa,0,0,0,0,2049),retired
    except BaseException:
        backing.close()
        raise


def run(fn,backing,options,retired):
    errors=[]
    accesses=[]
    @MonitorRead
    def physical(_,addr,out,n):
        try:
            data=backing.read(addr,n)
            assert len(data)==n
            C.memmove(out,data,n)
            accesses.append((addr,n))
            return 1
        except Exception as e:
            errors.append((type(e).__name__,n))
            return 0
    result=Run()
    buf=(Y*log.N)()
    table=(Y*0xc000).from_buffer_copy(b'\xa5'*0xc000)
    rc=fn(C.byref(options),physical,None,buf,table,len(table),C.byref(result))
    assert not errors and rc==result.component_status==result.memory_status==0,(
        rc,result.stage,result.memory_status,result.width,errors)
    inv,state,model=result.inventory,result.cold,result.model
    assert result.rows==11 and inv.count==22 and inv.resolved==5
    assert result.reads+result.rows+1==len(accesses)
    assert struct.unpack_from('<QQ',bytes(result.input),16)==(state.log.dt,state.log.dt_length)
    assert state.log.bootargs==struct.unpack_from('<Q',bytes(result.input),0x58)[0]
    assert state.config[0]==1
    assert state.log.tickets==state.log.completed
    if options.records:
        assert result.stage==3 and state.stop==0x20808 and not model.stop
        assert state.page_count==2 and state.query_count==1 and not state.table
        assert not state.table_bytes and bytes(table)==b'\xa5'*len(table)
    else:
        assert result.stage==4 and state.stop==0x20894 and model.stop==0x1b258
        assert state.entries==options.entries and state.page_count==4 and state.query_count==2
        assert state.table_bytes==0x8000 and bytes(table)==bytes(0x8000)+b'\xa5'*0x4000
        assert model.identity==1 and not model.found
        assert state.log.tickets==4
        assert b'unable to find model property in /' in bytes(buf)[2*128:3*128]
    assert state.log.allocated==state.page_count*cold.PAGE
    assert state.log.cursor==state.pages[0]+state.log.allocated
    return dict(stage=result.stage,cold_stop=hex(state.stop),diagnostic_stop=hex(model.stop),
                caller_stores=retired,regions=result.rows,images=inv.count,selected=inv.resolved,
                typed_reads=result.reads,physical_reads=len(accesses),typed_bytes=result.bytes,
                used_pages=inv.used_pages,command_length=inv.command_length,model_found=bool(model.found),
                model_identity=model.identity if model.stop else None,examined=model.properties,
                messages=state.log.tickets,observed_page_requests=state.page_count,entries=state.entries,
                table_bytes=state.table_bytes)


def main():
    expected=load(handoff.LIVE/'monitor-input/checks.json')['phases']
    with tempfile.TemporaryDirectory() as tmp:
        cold.build(tmp,('boot_input.c','model_bus.c','monitor_start.c','../vm_bootstrap/monitor_regions.c'))
        lib=C.CDLL(str(Path(tmp)/'cold.so'))
        fn=lib.txm_monitor_start
        fn.argtypes=[C.POINTER(Options),MonitorRead,C.c_void_p,C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(Run)]
        results={}
        for phase in ('caller','constructor','exit'):
            cases={}
            for actor in ('target','C'):
                reader,options,stores=install(phase,actor)
                with closing(reader):
                    row=run(fn,reader,options,stores)
                    assert row['used_pages']==expected[phase]['used_pages']
                    assert row['cold_stop']==expected[phase]['cold_stop']
                    assert row['command_length']==expected[phase]['command_length']
                    cases[actor]=dict(empty=row)
                    if phase=='caller':
                        options.records=10
                        options.list=log.BOOT+0x800
                        cases[actor]['nonempty']=run(fn,reader,options,stores)
                print(phase,actor,row['cold_stop'],row['diagnostic_stop'],row['physical_reads'],flush=True)
            assert cases['target']==cases['C']
            results[phase]=cases['C']
    out=handoff.LIVE/'monitor-start'
    out.mkdir(exist_ok=True)
    report=dict(status='PASS_SPTM_RAM_TO_TXM_C',phases=results,native_boot_admission=False,
                anchors='Two physical source locations from the actor-specific producer reads.',
                scope='Composed software fragments. No Python VA resolution or decoded tree, '
                      'no external page completions. The nonempty list stops before consuming records.')
    write(out/'checks.json',report)
    print(report['status'])


if __name__=='__main__':
    main()
