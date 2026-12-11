"""Only new AT L2-block inputs; no old page cases or guest prefix replay."""
from __future__ import annotations
import argparse,copy,ctypes as C,gzip,json,subprocess,types
from pathlib import Path
import mmu_at as at

NAMES=('sctlr_el1','tcr_el1','ttbr0_el1','mair_el1')
PROFILE=at.ClassicEL1NS('explicit new AT-block software classic EL1 NS ABI',0,0,0).input()


def write(path,value):path.write_text(json.dumps(value,indent=2)+'\n')


class Physical:
    def __init__(self,cells):
        self.bytes={c['address']+i:b for c in cells for i,b in enumerate(c['value'].to_bytes(8,'little'))
                    if c.get('available',255)&(1<<i)}
    def physical(self,address,width):return bytes(self.bytes[address+i]for i in range(width))


class Probe:
    def __init__(self,bus):self.bus,self.cells=bus,[]
    def physical(self,address,width):
        assert width==8
        try:data=self.bus.physical(address,width)
        except KeyError:
            self.cells.append(dict(address=address,value=0,available=0));raise
        self.cells.append(dict(address=address,value=int.from_bytes(data,'little'),available=255));return data


def observe(name,bus,arch,va,adapter=False):
    probe=Probe(bus);before=copy.deepcopy((arch.values,arch.inputs))
    regs={n:at._reg(arch,n)for n in NAMES if n in arch.values or n in arch.inputs}
    try:
        if adapter:
            arch.events=[];arch.operation=lambda *args:(_ for _ in ()).throw(AssertionError(args))
            at.install_s1e1r(probe,arch)
            assert arch.operation(0x967E8,at.SYS_AT,va,0)==0
            par=arch.values['par_el1']
        else:par=at.translate_s1e1r(probe,arch,va)
        result=dict(kind='par',value=par)
    except at.MissingInput as exc:result=dict(kind='missing',detail=str(exc))
    except at.UnsupportedRegime as exc:result=dict(kind='unsupported',detail=str(exc))
    if adapter:
        assert arch.inputs==before[1]and arch.values==dict(before[0],par_el1=par)
        assert len(arch.events)==1
    else:assert before==(arch.values,arch.inputs),'AT mutated registers or inputs'
    return dict(name=name,regs=regs,profile=arch.inputs.get('mmu_at_profile'),va=va,
                cells=probe.cells,result=result,adapter=adapter)


def cases():
    def fresh(name):
        return dict(name=name,va=0xF0012345,
            regs=dict(sctlr_el1=5,tcr_el1=0x240808118,ttbr0_el1=0xABCD000000010080,mair_el1=0xff),
            cells=[dict(address=0x10080,value=0x40003),dict(address=0x403C0,value=0x12000701)],
            profile=copy.deepcopy(PROFILE),expected=dict(kind='par',pa_page=0x12012000,attr=255,sh=3))
    out=[]
    def add(name):c=fresh(name);out.append(c);return c
    add('AT-block-nonidentity-byte-offset')
    c=add('AT-block-last-byte');c['va']=0xF1FFFFFF;c['expected']['pa_page']=0x13FFF000
    c=add('AT-block-AF0-level2');c['cells'][-1]['value']&=~1024;c['expected']=dict(kind='par',value=0x815)
    c=add('AT-block-OA40-size-fault');c['cells'][-1]['value']|=1<<40;c['expected']=dict(kind='par',value=0x805)
    c=add('AT-block-reserved-OA-bit14');c['cells'][-1]['value']|=1<<14;c['expected']=dict(kind='unsupported')
    c=add('AT-block-RES0-bit12');c['cells'][-1]['value']|=1<<12;c['expected']=dict(kind='unsupported')
    c=add('AT-block-leaf-extension-bit59');c['cells'][-1]['value']|=1<<59;c['expected']=dict(kind='unsupported')
    c=add('AT-L1-block-still-unsupported');c['cells'][0]['value']=1;c['expected']=dict(kind='unsupported')
    c=add('AT-block-missing-byte');c['cells'][-1]['available']=127;c['expected']=dict(kind='missing')
    c=add('AT-block-invalid-descriptor');c['cells'][-1]['value']=0;c['expected']=dict(kind='par',value=0x80D)
    c=add('AT-block-C0-normal-becomes-NC');c['regs']['sctlr_el1']=1;c['expected'].update(attr=0x44,sh=2)
    c=add('AT-block-normal-NC-forces-outer-shareable');c['regs']['mair_el1']=0x44;c['expected'].update(attr=0x44,sh=2)
    c=add('AT-block-device-forces-outer-shareable');c['regs']['mair_el1']=4;c['expected'].update(attr=4,sh=2)
    c=add('AT-block-nonshareable-normal');c['cells'][-1]['value']&=~0x300;c['expected']['sh']=0
    c=add('AT-block-inner-shareable-normal');c['expected']['sh']=3
    c=add('AT-block-reserved-SH01');c['cells'][-1]['value']&=~0x200;c['expected']=dict(kind='unsupported')
    c=add('AT-block-invalid-MAIR');c['regs']['mair_el1']=0xF0;c['expected']=dict(kind='unsupported')
    c=add('AT-block-PAN-false-read');c['regs']['pan']=1;c['cells'][-1]['value']|=64
    c=add('AT-block-readonly-PXN-readable');c['cells'][-1]['value']|=128|(1<<53)|(1<<54)
    c=add('AT-block-hierarchical-attributes-readable');c['cells'][0]['value']|=(3<<61)|(1<<59)|(1<<60)
    c=add('AT-block-missing-MAIR');del c['regs']['mair_el1'];c['expected']=dict(kind='missing')
    c=add('AT-block-unknown-profile');c['profile']=None;c['expected']=dict(kind='missing')
    c=add('AT-block-explicit-PAR-implementation-bits')
    c['profile'].update(ns_unknown_bit=1,success_impl_bit10=1,fault_impl_high16=0xBEEF)
    c=add('AT-block-fault-implementation-bits');c['profile']['fault_impl_high16']=0xBEEF
    c['cells'][-1]['value']&=~1024;c['expected']=dict(kind='par',value=(0xBEEF<<48)|0x815)
    return out


def saved_bus(args):
    import mmu_bootstrap as boot
    saved=json.loads(gzip.decompress((args.parent/'checkpoint.json.gz').read_bytes()))
    source=json.loads((args.parent/'source.json').read_text())
    arch=types.SimpleNamespace(values=copy.deepcopy(saved['architecture']['values']),
                              inputs=copy.deepcopy(saved['architecture']['inputs']))
    arch.inputs['mmu_at_profile']=copy.deepcopy(PROFILE)
    bus=boot.BootMemory(args.payload.read_bytes(),int(source['code_base'],16),int(source['data_delta'],16),arch)
    bus.bytes=boot.unpack(saved['ram_overlay']);bus.initialized_data=tuple(tuple(v)for v in saved['file_data_ranges'])
    before=bus.bytes.copy();rows=[]
    for va in (0xF0000000,0xF0012345,0xF1FFFFFF):
        row=observe('same-reset-AT-block-'+hex(va),bus,arch,va)
        row['expected']=dict(kind='par',value=(va&~4095)|0x900);rows.append(row)
        assert row['cells'][-1]==dict(address=0xF43C0,value=0x600000F0000445,available=255)
    row=observe('same-reset-AT-block-install-adapter',bus,arch,0xF0000000,True)
    row['expected']=dict(kind='par',value=0xF0000900);rows.append(row)
    assert bus.bytes==before
    return rows,dict(parent=str(args.parent/'checkpoint.json.gz'),native_frame=saved['frame']['pc'],
        parent_status=saved['check']['status'],guest_instructions=0,same_Bus_RAM_mutations=0,
        new_RAM_inputs=0,profile_native=False,profile_source=PROFILE['source'])


class Cell(C.Structure):_fields_=[(name,C.c_uint64)for name in ('address','value','available')]


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,default=Path('../../ane-mmu-at-block'))
    p.add_argument('--parent',type=Path,default=Path('../../ane-mmu-runtime-map'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True)
    if not(args.output/'target.json').exists():
        write(args.output/'experiment.json',dict(hypothesis='AT S1E1R L2 block produces effective-attribute PAR from same-Bus tables without PAN consumption',
            expected='new block PAR/fault/missing results match independent C; old page branch unchanged',
            guest_instructions=0,old67_replay=0,parent_guest_replay=0))
        tests=cases();write(args.output/'input.json',tests);rows=[]
        for c in tests:
            inputs={}if c['profile']is None else{'mmu_at_profile':c['profile']}
            row=observe(c['name'],Physical(c['cells']),types.SimpleNamespace(values=c['regs'],inputs=inputs),c['va'])
            row['expected']=c['expected'];rows.append(row)
        actual,receipt=saved_bus(args)
        write(args.output/'target.json',dict(rows=rows+actual,receipt=receipt))
    target=json.loads((args.output/'target.json').read_text())
    library=args.output/'reference.so'
    subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-shared','-fPIC','-O2',
                    '-o',str(library),str(Path(__file__).with_name('mmu_at_block.c'))],check=True)
    lib=C.CDLL(str(library.resolve()));fn=lib.mmu_at_block_reference
    fn.argtypes=[C.POINTER(C.c_uint64),C.c_uint,C.c_uint64,C.POINTER(Cell),C.c_size_t,
                 C.c_uint,C.c_uint,C.c_uint,C.c_uint,C.POINTER(C.c_uint64)];fn.restype=C.c_int
    checks=[]
    for row in target['rows']:
        result,expected=row['result'],row['expected'];profile=row['profile']or{}
        assert result['kind']==expected['kind'],(row['name'],result,expected)
        if result['kind']=='par':
            par=result['value']
            for name,value in expected.items():
                if name=='kind':continue
                actual={'value':par,'pa_page':par&0xFFFFFFFFF000,'attr':par>>56,'sh':par>>7&3}[name]
                assert actual==value,(row['name'],name,hex(actual),hex(value))
        cells=(Cell*len(row['cells']))(*(Cell(**c)for c in row['cells']))
        regs=(C.c_uint64*4)(*(row['regs'].get(n,0)for n in NAMES))
        present=sum(1<<i for i,n in enumerate(NAMES)if n in row['regs']);par=C.c_uint64()
        status=fn(regs,present,row['va'],cells,len(cells),bool(profile),profile.get('ns_unknown_bit',0),
                  profile.get('success_impl_bit10',0),profile.get('fault_impl_high16',0),C.byref(par))
        assert ('par','missing','unsupported')[status]==result['kind'],(row['name'],status,result)
        if status==0:assert par.value==result['value'],row['name']
        checks.append(dict(name=row['name'],result=result['kind'],C='PASS'))
    report=dict(status='PASS_AT_S1E1R_L2_BLOCK',new_cases=len(checks),software_cases=len(cases()),
        same_reset_cases=4,guest_instructions=0,old67_replay=0,same_Bus_RAM_mutations=0,
        checks=checks,receipt=target['receipt'])
    write(args.output/'checks.json',report)
    print(json.dumps({k:v for k,v in report.items()if k not in ('checks','receipt')},indent=2))


if __name__=='__main__':main()
