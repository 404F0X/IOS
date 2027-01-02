"""Save finite software AT inputs/outputs first, then check the cached outputs.

No ancestor checkpoint is restored or guest prefix executed by this module.
The original target's AT/MRS/consumer words are bound from the saved code map.
"""
from __future__ import annotations
import argparse,ast,copy,ctypes as C,hashlib,json,subprocess
from enum import IntEnum
from pathlib import Path
from types import SimpleNamespace
import mmu_at as at

NAMES=('sctlr_el1','tcr_el1','ttbr0_el1','mair_el1')


def write(path,value):path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')


def cases():
    profile=at.ClassicEL1NS('finite software ABI; explicit effective-attribute reporting, UNKNOWN NS=0 and implementation bits=0',0,0,0).input()
    original=dict(name='wb-nonidentity',va=0x38000,
        regs=dict(zip(NAMES,(5,(2<<32)|0x40808118,0x10080,0xFF))),
        profile=profile,cells=[dict(address=0x10080,value=0x20403,available=255),
          dict(address=0x20000,value=0x24403,available=255),
          dict(address=0x24070,value=0x123400403,available=255)],
        expected=dict(kind='par',par=0xFF00000123400800))
    out=[original]
    def add(name,kind='par',par=None):
        case=copy.deepcopy(original);case['name']=name
        case['expected']=dict(kind=kind)
        if par is not None:case['expected']['par']=par
        out.append(case);return case
    def leaf(name,value,par):
        case=add(name,par=par);case['cells'][2]['value']=value;return case
    leaf('wb-inner-shareable',0x123400703,0xFF00000123400980)
    leaf('wb-outer-shareable',0x123400603,0xFF00000123400900)
    for ap in(0x40,0x80,0xC0):leaf('el1-read-AP-'+hex(ap>>6),0x123400403|ap,0xFF00000123400800)
    case=add('offset-bits13-12-retained',par=0xFF00000123403800);case['va']=0x3B29C
    case=add('normal-cache-disabled-effective-NC',par=0x4400000123400900);case['regs']['sctlr_el1']=1
    case=leaf('normal-NC-forces-outer-SH',0x123400703,0x4400000123400900);case['regs']['mair_el1']=0x44
    for attr in(0,4,8,12):
        case=add('device-'+hex(attr),par=(attr<<56)|0x123400900);case['regs']['mair_el1']=attr
    case=leaf('attribute-index7',0x12340041F,0xBB00000123400800);case['regs']['mair_el1']=0xBB00000000000000
    case=add('explicit-NS-unknown-bit1',par=0xFF00000123400A00);case['profile']['ns_unknown_bit']=1
    case=add('explicit-success-implementation-bit10',par=0xFF00000123400C00);case['profile']['success_impl_bit10']=1
    case=add('TTBR-ASID-not-PA',par=0xFF00000123400800);case['regs']['ttbr0_el1']|=0x1234<<48
    case=add('last-root-entry',par=0xFF00000123400800);case['va']|=15<<36;case['cells'][0]['address']+=15*8
    for i in range(3):
        case=add('invalid-L'+str(i+1),par=(0x80B,0x80D,0x80F)[i]);case['cells'][i]['value']=0
        case=add('missing-byte-L'+str(i+1),'missing');case['cells'][i]['available']=0xFE
        case=add('OA-address-size-L'+str(i+1),par=(0x803,0x805,0x807)[i]);case['cells'][i]['value']|=1<<40
    case=add('invalid-with-ignored-high-bits',par=0x80B);case['cells'][0]['value']=0xFFFF000000000002
    case=add('explicit-fault-implementation-high16',par=0xBEEF00000000080B)
    case['cells'][0]['value']=0;case['profile']['fault_impl_high16']=0xBEEF
    leaf('L3-encoding01-translation-fault',0x123400401,0x80F)
    leaf('L3-access-flag-fault',0x123400003,0x817)
    case=add('TTBR-address-size',par=0x801);case['regs']['ttbr0_el1']=1<<40
    for name in NAMES:
        case=add('missing-'+name,'missing');del case['regs'][name]
    case=add('unknown-register-None','missing');case['regs']['sctlr_el1']=None
    case=add('missing-explicit-profile','missing');case['profile']=None
    case=add('register-value-precedes-explicit-input',par=0xFF00000123400800)
    case['reg_inputs']={'sctlr_el1':0,'mair_el1':0}
    case=add('registers-from-explicit-input-bank',par=0xFF00000123400800)
    case['reg_inputs']=case['regs'];case['regs']={}
    for name,reg,bits in(('MMU-disabled','sctlr_el1',1),('big-endian-tables','sctlr_el1',1<<25),
            ('TBI0','tcr_el1',1<<37),('HA','tcr_el1',1<<39),('HD','tcr_el1',1<<40),
            ('HPD0','tcr_el1',1<<41),('EPD0','tcr_el1',1<<7),('DS','tcr_el1',1<<59)):
        case=add(name,'unsupported');case['regs'][reg]^=bits
    case=add('IPS52','unsupported');case['regs']['tcr_el1']^=4<<32
    case=add('TG0-4K','unsupported');case['regs']['tcr_el1']^=2<<14
    case=add('T0SZ25','unsupported');case['regs']['tcr_el1']^=1
    case=add('unaligned-root','unsupported');case['regs']['ttbr0_el1']|=8
    case=add('CnP-not-in-profile','unsupported');case['regs']['ttbr0_el1']|=1
    case=add('high-VA-outside-regime','unsupported');case['va']=1<<40
    for name,value in(('SH01',0x123400503),('reserved-low',0x123401403),
        ('extended-output',0x123400403|(1<<48)),('GP',0x123400403|(1<<50)),
        ('DBM',0x123400403|(1<<51)),('extended-leaf',0x123400403|(1<<59))):
        case=add(name,'unsupported');case['cells'][2]['value']=value
    for attr in(0x40,0xA0,0xF0,0x01,0x10):
        case=add('unmodeled-MAIR-'+hex(attr),'unsupported');case['regs']['mair_el1']=attr
    case=add('valid-L1-block','unsupported');case['cells'][0]['value']&=~2
    case=add('valid-L2-block','unsupported');case['cells'][1]['value']&=~2
    return out


class SoftwareBus:
    def __init__(self,cells):
        self.bytes={};self.reads=[]
        for cell in cells:
            data=cell['value'].to_bytes(8,'little')
            self.bytes.update({cell['address']+i:data[i]for i in range(8)if cell['available']>>i&1})
    def physical(self,address,width):
        self.reads.append(dict(address=address,width=width))
        return bytes(self.bytes[address+i]for i in range(width))


def architecture(case):
    inputs=copy.deepcopy(case.get('reg_inputs',{}))
    if case['profile']is not None:inputs['mmu_at_profile']=copy.deepcopy(case['profile'])
    arch=SimpleNamespace(values=copy.deepcopy(case['regs']),inputs=inputs,events=[])
    def operation(pc,word,a,b):
        if(pc,word)==(0x967F0,0xD5387408):return arch.values['par_el1']
        raise KeyError(('unknown operation',hex(pc),hex(word)))
    arch.operation=operation;return arch


def run_target(case,adapter=False):
    bus=SoftwareBus(case['cells']);arch=architecture(case)
    if adapter:arch.values['par_el1']=0x1122334455667788;at.install_s1e1r(bus,arch)
    before=copy.deepcopy(dict(values=arch.values,inputs=arch.inputs,bytes=bus.bytes,events=arch.events))
    try:
        if adapter:
            returned=arch.operation(0x967E8,0xD5087808,case['va'],0)
            result=dict(kind='par',par=arch.operation(0x967F0,0xD5387408,0,0),returned=returned)
        else:result=dict(kind='par',par=at.translate_s1e1r(bus,arch,case['va']))
    except at.MissingInput as exc:result=dict(kind='missing',detail=str(exc))
    except at.UnsupportedRegime as exc:result=dict(kind='unsupported',detail=str(exc))
    return dict(name=case['name'],result=result,reads=bus.reads,before=before,
        after=dict(values=arch.values,inputs=arch.inputs,bytes=bus.bytes,events=arch.events))


class Cell(C.Structure):_fields_=[(name,C.c_uint64)for name in('address','value','available')]


def source_binding(args):
    # Only static words from the archived target code inventory, no checkpoint RAM.
    inventory=json.loads(args.binding.read_text())
    words=[r for r in inventory['words']if 0x967E8<=int(r[0],16)<0x96804]
    required={0x967E8:'087808d5',0x967F0:'087438d5'}
    actual={int(r[0],16):r[1]for r in words}
    assert all(actual[p]==word for p,word in required.items()),actual
    return dict(words=words,source=str(args.binding),UUID=inventory['UUID'],
        AT='967e8 AT S1E1R,X8',MRS='967f0 MRS X8,PAR_EL1',
        consumer='967f4 AND [49:12];967f8 TST F;967fc CSINV failure=-1',
        source_RAM_imported=False)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,default=Path('../../ane-mmu-at'))
    parser.add_argument('--binding',type=Path,default=Path('../../ane-bootstrap-configuration/source.json'))
    parser.add_argument('--m1n1',type=Path,default=Path('../recovered-artifacts/sources/m1n1-1c6e5d8914628250709350418546f6bdc426f8cd'))
    args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=True)
    tests=cases();software_input=dict(origin='explicit bounded software; no guest Bus/checkpoint imported',
        foreign_RAM_imported=False,parent_guest_instructions=0,cases=tests,source_binding=source_binding(args),
        model_sha256=hashlib.sha256(Path(at.__file__).read_bytes()).hexdigest())
    ip=args.output/'input.json'
    if ip.exists():assert json.loads(ip.read_text())==software_input,'changed inputs require distinct output'
    else:write(ip,software_input)
    tp=args.output/'target.json'
    if not tp.exists():
        # A complete target receipt precedes ANY oracle/check assertion.
        target=dict(inputs=software_input,results=[run_target(case)for case in tests],
            adapter=[run_target(next(c for c in tests if c['name']==name),True)
                     for name in('wb-nonidentity','invalid-L3','missing-byte-L3')])
        write(tp,target)
    target=json.loads(tp.read_text());assert target['inputs']==software_input
    so=args.output/'mmu_at.so'
    subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-shared','-fPIC','-O2',
        '-o',str(so),str(Path(__file__).with_name('mmu_at.c'))],check=True)
    lib=C.CDLL(str(so.resolve()));fn=lib.mmu_at_reference
    fn.argtypes=[C.POINTER(C.c_uint64),C.c_uint,C.c_uint64,C.POINTER(Cell),C.c_size_t,
        C.c_uint,C.c_uint,C.c_uint,C.c_uint,C.POINTER(C.c_uint64)];fn.restype=C.c_int
    lib.mmu_at_target_consumer.argtypes=[C.c_uint64];lib.mmu_at_target_consumer.restype=C.c_uint64
    rows=[]
    for case,saved in zip(tests,target['results'],strict=True):
        assert saved['name']==case['name'];result=saved['result'];expected=case['expected']
        assert all(result[k]==v for k,v in expected.items()),(case['name'],result,expected)
        combined={**case.get('reg_inputs',{}),**case['regs']}
        present=sum(1<<i for i,name in enumerate(NAMES)if type(combined.get(name))is int)
        regs=(C.c_uint64*4)(*(combined.get(name)or 0 for name in NAMES));cells=(Cell*len(case['cells']))(*(Cell(**c)for c in case['cells']))
        policy=case['profile']or{};par=C.c_uint64()
        status=fn(regs,present,case['va'],cells,len(cells),int(case['profile']is not None),
            policy.get('ns_unknown_bit',0),policy.get('success_impl_bit10',0),policy.get('fault_impl_high16',0),C.byref(par))
        assert ('par','missing','unsupported')[status]==result['kind'],(case['name'],status,result)
        if status==0:assert par.value==result['par'],(case['name'],hex(par.value),result)
        assert saved['before']==saved['after'],'pure API mutated architectural input'
        rows.append(dict(name=case['name'],kind=result['kind'],C='PASS'))
    for saved in target['adapter']:
        before,after,result=saved['before'],saved['after'],saved['result']
        assert before['bytes']==after['bytes']and before['inputs']==after['inputs']
        if result['kind']=='missing':assert before==after
        else:
            par=result['par'];assert after['values']==dict(before['values'],par_el1=par)
            assert len(after['events'])==1 and result['returned']==0
            expected=(1<<64)-1 if par&1 else 0x123400000
            assert lib.mmu_at_target_consumer(par)==expected
    # Execute only the pinned upstream enum's unchanged AST, without live imports.
    path=args.m1n1/'proxyclient/m1n1/sysreg.py';data=path.read_bytes()
    assert hashlib.sha256(data).hexdigest()=='549fb4657ca03e62595cc69d8c55e1f63d07b28035d3be88e64a4339b5d6f97a'
    definition=next(n for n in ast.parse(data).body if isinstance(n,ast.ClassDef)and n.name=='DABORT_DFSC')
    namespace=dict(IntEnum=IntEnum);exec(compile(ast.Module(body=[definition],type_ignores=[]),str(path),'exec'),namespace)
    enum=namespace['DABORT_DFSC'];faults={name:int(enum[name])for name in('XLAT_L1','XLAT_L2','XLAT_L3','AF_L3','ASIZE_L0','ASIZE_L3')}
    assert faults==dict(XLAT_L1=5,XLAT_L2=6,XLAT_L3=7,AF_L3=11,ASIZE_L0=0,ASIZE_L3=3)
    check=dict(status='PASS_SAME_BUS_AT_PAR',new_software_AT_cases=len(rows),new_adapter_cases=len(target['adapter']),
        new_guest_instructions=0,old_guest_replay=0,independent_C=rows,pinned_m1n1_DABORT_DFSC=faults,
        target_cached_before_check=True,physical_descriptor_only=True,output_PA_data_backing_required=False,
        missing_bytes_remain_missing=True,adapter_missing_preserves_old_PAR=True,
        native_configuration_967e8_Frame_preserved=True)
    write(args.output/'checks.json',check)
    print(json.dumps({k:v for k,v in check.items()if k!='independent_C'}))


if __name__=='__main__':main()
