"""Continue the same runtime machine with target-declared raw arena backing."""
from __future__ import annotations
import argparse,inspect,json,types
from pathlib import Path
import mmu_runtime_zva as prior

boot,pool=prior.boot,prior.pool
EXTRA=((0x95974,0x959ac),)


class Memory(prior.Memory):
    """Same byte writes, with contiguous writes compacted in the trace only."""
    def zva(self,address,size):
        first=len(self.accesses)
        super().zva(address,size)
        rows=self.accesses[first:]
        assert len(rows)==size and all(r==('w',self.pc,address+j,1,'00')for j,r in enumerate(rows))
        self.accesses[first:]=[('w',self.pc,address,size,'00'*size)]
    def write(self,address,data):
        super().write(address,data)
        if len(self.accesses)<2:return
        a,b=self.accesses[-2:]
        if a[0]==b[0]=='w' and a[1]==b[1] and a[2]+a[3]==b[2]:
            self.accesses[-2:]=[('w',a[1],a[2],a[3]+b[3],a[4]+b[4])]


def build(args):
    runtime=types.SimpleNamespace(**vars(prior.runtime));runtime.RUNTIME=prior.runtime.RUNTIME+EXTRA
    return types.FunctionType(prior.build.__code__,dict(vars(prior),runtime=runtime))(args)


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    saved,bus,arch,frame,engine=prior.restore_checkpoint(payload,artifact_root,directory,stage)
    bus.__class__=Memory
    return saved,bus,arch,frame,engine


def original(bus,arch,target,output):
    # The arena loop is larger than the small component oracle's 100k budget.
    # Reuse its real DC execution and comparisons with a bounded 1M budget.
    def source(function):
        text=inspect.getsource(function)
        if function is boot.original:
            marker='    source = inspect.getsource(pool.original_check)'
            assert marker in text
            text=text.replace(marker,marker+".replace('count=100000)', 'count=1000000)')")
        return text
    proxy=types.SimpleNamespace(**vars(inspect));proxy.getsource=source
    oracle=types.FunctionType(prior.original.__code__,dict(vars(prior),inspect=proxy))
    return oracle(bus,arch,target,output)


def range_provenance(payload,output,source,bus,arch):
    """Read declaration and original descriptors; execute no guest code."""
    provenance=[]
    for row in source['backing_admission']['extents']:
        va=int(row['virtual'],16);base=arch.values['ttbr0_el1'];entries=16;chain=[]
        for shift in (36,25,14):
            address=base+(va>>shift&(entries-1))*8
            descriptor=int.from_bytes(bus.physical(address,8),'little')
            chain.append(dict(address=hex(address),raw=hex(descriptor)))
            base=descriptor&(((1<<42)-1)&~0x3fff);entries=2048
        assert descriptor&3==3 and descriptor&0x80==0
        provenance.append(dict(**row,table_chain=chain,leaf_writable=True))
    raw=payload.read_bytes();image=pool.macho(raw)
    owners=[s for s in pool.image_sections(raw)if int(s['address'],16)<=0xd9d70<int(s['address'],16)+int(s['size'],16)]
    pool.write(output/'range-provenance.json',dict(arena_section=source['arena_section'],
        caller=source['arena_bounds_producer'],relationships=source['range_relationships'],
        writable_original_table_walks=provenance,next_DATA_source=dict(address='0xd9d70',sections=owners,
            file_template_bytes=pool.read_va(raw,image['segments'],0xd9d70,4).hex(),template_admitted_as_live=False)))


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    assert not(args.output/'actual-arena-clear-target.json.gz').exists(),'target exists; use cached checker/restore'
    pool.write(args.output/'experiment.json',dict(
        hypothesis='exact target ADR/ADRP bounds and Mach-O _rtk_page_tables support poisoned raw storage; original memset produces arena content and resumes94920 until next unknown input',
        expected='complete target arena clear on original writable translations; no file-template, CPU or MMIO default input',parent_guest_replay=0))
    parent,bus,arch,frame,_=prior.restore_checkpoint(args.payload,args.artifact_root,args.parent)
    assert(frame.pc,frame.error,frame.detail)==(0x93560,1,0xf8000)
    assert arch.inputs['dczid_el0']==4 and arch.inputs['zva_el1_allowed']
    binding,directory=build(args);code,words,raw,image=binding
    assert all(code[a]==w for a,w in bus.code.items())
    sections=pool.image_sections(raw);arena=next(s for s in sections if s['name']=='_rtk_page_tables')
    start,size=int(frame.x[0]),int(frame.x[2]);end=start+size
    assert (start,size,end)==(0xf8000,0x3c0000,0x4b8000)
    assert(int(arena['address'],16),int(arena['size'],16))==(start,size)
    number=lambda v:int(v,0)if isinstance(v,str)else v
    segment=next(s for s in image['segments']if s['name']==arena['segment'])
    assert number(segment['initprot'])&2
    assert number(segment['vmaddr'])<=start<end<=number(segment['vmaddr'])+number(segment['vmsize'])
    assert code[0x9604]==bytes.fromhex('f34f7710') and code[0x9608]==bytes.fromhex('682500f0')
    rows=[]
    for va in range(start,end,0x4000):
        pa=bus.translate(va,'w');assert bus.translate(va+0x3fff,'w')==pa+0x3fff
        assert not any(pa+j in bus.bytes for j in range(0x4000))
        rows.append(dict(virtual=hex(va),physical=hex(pa),size=0x4000))
    oldwords=len(bus.code);bus.code=code;bus.__class__=Memory
    newarch=prior.Architecture(words);newarch.restore(arch.state());arch=newarch;bus.arch=arch;arch.bus=bus
    source=pool.read(args.parent/'source.json');source.update(words=words,same_machine_parent=str(args.parent.resolve()),
        arena_section=arena,arena_segment=segment,new_words=len(code)-oldwords,
        added_code_windows=[[hex(a),hex(b)]for a,b in EXTRA],
        arena_bounds_producer=dict(start='9604 ADR X19,f8000',end='9608 ADRP X8,4b8000;9614 ADD #0',size='961c SUB X20,X8,X19',call='9624 BL935b4'),
        backing_admission=dict(role='EXPLICIT_LOADER_RAW_WRITABLE_BACKING_COMPONENT',poison='cc',zero_bytes_supplied=0,
            extents=rows,source='exact original caller bounds, matching Mach-O section, original writable page-table walks',native_device_allocation=False),
        range_relationships=dict(text='[0,d4000)',stack='[daa70,eaa70)',bootstrap_tables='[f0000,f8000)',
            arena='[f8000,4b8000)',fwinfo='[4b8000,4b8100)',BSS='[4b8180,50c0d0)'))
    pool.write(args.output/'source.json',source)
    range_provenance(args.payload,args.output,source,bus,arch)
    for row in rows:bus.put(int(row['physical'],16),b'\xcc'*row['size'])
    abi=pool.load_abi(args.artifact_root);engine=abi.Native(bus,arch,frame,directory/'map.so')
    initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes);before=arch.state()
    before.update(mmio_writes=list(bus.mmio_writes),fetches=bus.fetches,walk_count=bus.walk_count)
    pool.write(args.output/'raw-arena-backing-admitted.json.gz',prior.prior.snapshot(bus,arch,frame,admission=source['backing_admission']))
    bus.accesses=[];frame.error=frame.detail=0
    outcome=engine.run(0x95000)
    target=prior.prior.snapshot(bus,arch,frame,initial_frame=initial,initial_ram=ram,initial_architecture=before,
        result=outcome,accesses=list(bus.accesses))
    pool.write(args.output/'actual-arena-clear-target.json.gz',target)
    report=dict(status='TARGET_STORED',arena_bytes=size,raw_backing_pages=len(rows),zero_input_bytes=0,
        pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),parent_guest_replay=0,profile=source['architecture_profile'],profile_native=False)
    pool.write(args.output/'checkpoint.json.gz',prior.prior.snapshot(bus,arch,frame,check=report));pool.write(args.output/'checks.json',report)
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-mmu-runtime-zva'),('base-map','../../ane-target-task/dma-map'),('output','../../ane-mmu-runtime-arena')]:p.add_argument('--'+k,type=Path,default=Path(d))
    run(p.parse_args())
