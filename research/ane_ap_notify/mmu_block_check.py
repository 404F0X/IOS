"""New block/page permission inputs; consume saved reset tables, zero guest replay."""
from __future__ import annotations
import argparse,copy,ctypes as C,gzip,json,subprocess,types
from pathlib import Path
import mmu_at as at
import mmu_block as model

NAMES=('sctlr_el1','tcr_el1','ttbr0_el1','mair_el1','pan')
FIELDS=('pa','va_base','pa_base','size','level','descriptor_address','descriptor')
PROFILE=at.ClassicEL1NS('explicit software classic EL1 NS ordinary-access ABI; not native CPU discovery',0,0,0).input()


def write(path,value):
    path.write_text(json.dumps(value,indent=2)+'\n')


class Physical:
    def __init__(self,cells):
        self.bytes={c['address']+i:b for c in cells for i,b in enumerate(c['value'].to_bytes(8,'little'))
                    if c.get('available',255)&(1<<i)}
    def physical(self,address,width):
        return bytes(self.bytes[address+i]for i in range(width))


class Probe:
    def __init__(self,bus):self.bus,self.cells=bus,[]
    def physical(self,address,width):
        assert width==8,'walker must read exactly one descriptor at a time'
        try:data=self.bus.physical(address,width)
        except KeyError:
            self.cells.append(dict(address=address,value=0,available=0));raise
        self.cells.append(dict(address=address,value=int.from_bytes(data,'little'),available=255))
        return data


def observe(name,bus,arch,va,kind):
    probe=Probe(bus)
    regs={n:at._reg(arch,n)for n in NAMES if n in arch.values or n in arch.inputs}
    before=copy.deepcopy((arch.values,arch.inputs))
    try:result=dict(kind='success',mapping=model.walk_s1e1(probe,arch,va,kind))
    except model.TranslationFault as exc:result=dict(kind='fault',status=exc.status,reason=exc.reason,level=exc.level)
    except model.MissingInput as exc:result=dict(kind='missing',detail=str(exc))
    except model.UnsupportedRegime as exc:result=dict(kind='unsupported',detail=str(exc))
    assert before==(arch.values,arch.inputs),'walker mutated register/profile input'
    return dict(name=name,va=va,access=kind,regs=regs,profile='mmu_at_profile'in arch.inputs,
                cells=probe.cells,result=result)


def examples():
    def case(name,access='r',page=False):
        va=0xF0012345
        slots=[0x10080,0x40000+((va>>25)&2047)*8,0x80000+((va>>14)&2047)*8]
        vals=[0x40003,0x80003 if page else 0x12000401,0x123400403]
        return dict(name=name,access=access,va=va,regs=dict(sctlr_el1=5,tcr_el1=0x240808118,
                    ttbr0_el1=0xABCD000000010080,mair_el1=0xff,pan=0),
                    cells=[dict(address=a,value=v)for a,v in zip(slots,vals)][:3 if page else 2],
                    expected=dict(kind='success'))
    out=[]
    def add(name,access='r',page=False,leaf=0,root=0,l2=0,ctl=None,pan=None,expect=None):
        c=case(name,access,page);c['cells'][-1]['value']|=leaf;c['cells'][0]['value']|=root
        if page:c['cells'][1]['value']|=l2
        if ctl is not None:c['regs']['sctlr_el1']=ctl
        if pan is not None:c['regs']['pan']=pan
        if expect:c['expected']=expect
        out.append(c);return c
    perm2=dict(kind='fault',status=14);perm3=dict(kind='fault',status=15)
    add('block-nonidentity-read')
    add('block-end-offset',access='w')['va']=0xF1FFFFFF
    add('block-readonly-write','w',leaf=128,expect=perm2)
    add('block-APTable-write-denied','w',root=1<<62,expect=perm2)
    add('block-PXN-fetch-denied','x',leaf=1<<53,expect=perm2)
    add('block-PXNTable-fetch-denied','x',root=1<<59,expect=perm2)
    add('block-WXN-fetch-denied','x',ctl=5|(1<<19),expect=perm2)
    add('block-EL0-writable-fetch-denied','x',leaf=64,expect=perm2)
    add('block-EL0-readonly-fetch','x',leaf=64|128)
    add('block-UXN-leaf-does-not-deny-EL1','x',leaf=1<<54)
    add('block-UXNTable-does-not-deny-EL1','x',root=1<<60)
    add('block-PAN-user-read-denied',leaf=64,pan=1,expect=perm2)
    add('block-APTable-removes-user-PAN','w',leaf=64,root=1<<61,pan=1)
    add('block-APTable-removes-user-fetch','x',leaf=64,root=1<<61)
    c=add('block-AF-clear',expect=dict(kind='fault',status=10));c['cells'][-1]['value']&=~1024
    c=add('block-invalid-L2',expect=dict(kind='fault',status=6));c['cells'][-1]['value']=0
    c=add('block-missing-descriptor-byte',expect=dict(kind='missing'));c['cells'][-1]['available']=127
    c=add('block-reserved-unaligned-OA',expect=dict(kind='unsupported'));c['cells'][-1]['value']|=0x4000
    c=add('block-output-address-size',expect=dict(kind='fault',status=2));c['cells'][-1]['value']|=1<<40
    c=add('block-user-PAN-missing',leaf=64,expect=dict(kind='missing'));del c['regs']['pan']
    c=add('block-device-fetch-choice-unknown','x',expect=dict(kind='unsupported'));c['regs']['mair_el1']=0
    c=add('unsupported-granule',expect=dict(kind='unsupported'));c['regs']['tcr_el1']^=1<<14
    c=add('unsupported-hardware-AF-update',expect=dict(kind='unsupported'));c['regs']['tcr_el1']|=1<<39
    c=add('missing-root-register',expect=dict(kind='missing'));del c['regs']['ttbr0_el1']
    add('page-APTable-L2-write-denied','w',True,l2=1<<62,expect=perm3)
    add('page-PXNTable-L2-fetch-denied','x',True,l2=1<<59,expect=perm3)
    add('page-nonidentity-read','r',True)
    add('page-NSTable-NS-regime','r',True,root=1<<63)
    add('page-user-PAN-write-denied','w',True,leaf=64,pan=1,expect=perm3)
    c=add('page-AF-clear',page=True,expect=dict(kind='fault',status=11));c['cells'][-1]['value']&=~1024
    return out


def actual_saved(args):
    """Restore this checkpoint's own physical inventory, never execute a Frame."""
    import mmu_bootstrap as boot
    saved=json.loads(gzip.decompress((args.parent/'checkpoint.json.gz').read_bytes()))
    source=json.loads((args.parent/'source.json').read_text())
    arch=types.SimpleNamespace(values=copy.deepcopy(saved['architecture']['values']),
                              inputs=copy.deepcopy(saved['architecture']['inputs']))
    arch.inputs['mmu_at_profile']=PROFILE  # explicit function ABI, not native feature discovery
    bus=boot.BootMemory(args.payload.read_bytes(),int(source['code_base'],16),int(source['data_delta'],16),arch)
    bus.bytes=boot.unpack(saved['ram_overlay'])
    bus.initialized_data=tuple(tuple(r)for r in saved['file_data_ranges'])
    original=bus.bytes.copy()
    rows=[observe('same-reset-new-L2-block-'+k,bus,arch,0xF0012345,k)for k in ('r','w','x')]
    for row in rows:
        if row['access']!='x':
            assert row['result']['mapping']==dict(pa=0xF0012345,va_base=0xF0000000,pa_base=0xF0000000,
                size=0x2000000,level=2,descriptor_address=0xF43C0,descriptor=0x600000F0000445)
        else:assert row['result']['kind']=='fault'and row['result']['status']==14
    mapping=rows[0]['result']['mapping']
    try:backing=dict(result='bytes',data=bus.physical(mapping['pa'],4).hex())
    except KeyError as exc:backing=dict(result='strict-missing-output-backing',detail=str(exc))
    # A real instruction read through an already-produced page, with the new walker.
    row=observe('same-reset-code-page-execute',bus,arch,0x9663C,'x');rows.append(row)
    address=row['result']['mapping']['pa'];word=bus.physical(address,4).hex()
    assert word==dict((int(a,16),w)for a,w,_,_ in source['words'])[0x9663C]
    assert bus.bytes==original
    return rows,dict(parent_checkpoint=str(args.parent/'checkpoint.json.gz'),frame=saved['frame']['pc'],
        same_Bus_RAM_mutations=0,parent_guest_replay=0,new_RAM_inputs=0,
        explicit_profile=PROFILE,block_data_access=backing,code_access=dict(va='0x9663c',pa=hex(address),word=word),
        parent_check=saved['check'])


class Cell(C.Structure):
    _fields_=[(name,C.c_uint64)for name in ('address','value','available')]


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,default=Path('../../ane-mmu-block'))
    p.add_argument('--parent',type=Path,default=Path('../../ane-mmu-runtime-map'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True)
    if not(args.output/'target.json').exists():
        tests=examples()
        write(args.output/'experiment.json',dict(hypothesis='same-Bus physical walk supports actual new32MiB block and classic EL1 permission hierarchy',
            expected='actual block/page outputs match C; AF/AP/PXN/PAN faults remain distinct from missing bytes/regime',
            parent_guest_replay=0,old_67_inputs_replay=0,profile_native=False))
        write(args.output/'input.json',tests)
        rows=[]
        for c in tests:
            arch=types.SimpleNamespace(values=c['regs'],inputs={'mmu_at_profile':PROFILE})
            row=observe(c['name'],Physical(c['cells']),arch,c['va'],c['access']);row['expected']=c['expected'];rows.append(row)
        actual,receipt=actual_saved(args)
        # Preserve complete results before compiling/checking the independent reference.
        write(args.output/'target.json',dict(rows=rows+actual,receipt=receipt))
    target=json.loads((args.output/'target.json').read_text())
    library=args.output/'reference.so'
    subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-shared','-fPIC','-O2',
                    '-o',str(library),str(Path(__file__).with_name('mmu_block.c'))],check=True)
    lib=C.CDLL(str(library.resolve()));fn=lib.mmu_block_reference
    fn.argtypes=[C.POINTER(C.c_uint64),C.c_uint,C.c_uint,C.c_uint64,C.c_uint,C.POINTER(Cell),C.c_size_t,C.POINTER(C.c_uint64)]
    fn.restype=C.c_int;checks=[]
    for row in target['rows']:
        cells=(Cell*len(row['cells']))(*(Cell(**c)for c in row['cells']))
        regs=(C.c_uint64*5)(*(row['regs'].get(n,0)for n in NAMES))
        present=sum(1<<i for i,n in enumerate(NAMES)if n in row['regs']);out=(C.c_uint64*8)()
        status=fn(regs,present,row['profile'],row['va'],'rwx'.index(row['access']),cells,len(cells),out)
        expected=row.get('expected',{});result=row['result']
        assert all(result[k]==v for k,v in expected.items()),(row['name'],result,expected)
        assert ('success','missing','unsupported','fault')[status]==result['kind'],(row['name'],status,result)
        if status==0:assert dict(zip(FIELDS,list(out)[:7]))==result['mapping'],row['name']
        if status==3:assert out[7]==result['status'],row['name']
        checks.append(dict(name=row['name'],result=result['kind'],C='PASS'))
    write(args.output/'checks.json',dict(status='PASS_SAME_BUS_BLOCK_PAGE_WALK',new_cases=len(checks),
        software_cases=len(examples()),same_reset_cases=4,parent_guest_replay=0,old_67_inputs_replay=0,
        same_Bus_RAM_mutations=0,checks=checks,receipt=target['receipt']))
    print(json.dumps(dict(status='PASS_SAME_BUS_BLOCK_PAGE_WALK',new_cases=len(checks),parent_guest_replay=0),indent=2))


if __name__=='__main__':main()
