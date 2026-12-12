"""Real physical SPTM entry to its initial page-table producer, before DSB.

The original CPU fetches the actual source-loader bytes. Partial BootArgs are
explicit software function inputs, not the unfinished loader's final BootArgs.
Only the table producer body is compared with the independent structured C.
"""
from __future__ import annotations
import argparse,ast,copy,ctypes as C,json,struct,subprocess,sys
from pathlib import Path
from types import SimpleNamespace
import unicorn
from unicorn import arm64_const as A
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import sptm_loader_plan as loader
from sptm_loader_backing import LoaderBacking,Unbacked
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'vm_upl_lifetime'))
from vnode_reference_check import U,Bus,Read,Write,Action,load,save,compressed

HERE=Path(__file__).resolve().parent;B=0xfffffff027000000;VMIN=B+0x4000
FIRST=0x68388;TABLES=0x6b0d0;END=0x6b374;M=(1<<64)-1
class Result(C.Structure):
    _fields_=[(n,U)for n in 'stop missing width reads writes virt_base phys_base mem_size root0 root1 alignment_delta identity_base exit_nzcv'.split()]+[('status',C.c_uint)]

def physical(c,linked):return c['image_load_base']+linked-VMIN

def source_fields(plan):
    """Execute only original public-source assignments for the three fields.

    The revision/version are separate explicit software ABI inputs. Final DT,
    topOfKernelData, native host BootArgs and the loader handoff stay missing.
    """
    source=loader.SOURCE_ROOT/'hv/__init__.py';tree=ast.parse(source.read_text())
    hv=next(n for n in tree.body if isinstance(n,ast.ClassDef)and n.name=='HV')
    fn=next(n for n in hv.body if isinstance(n,ast.FunctionDef)and n.name=='_write_boot_args')
    nodes=fn.body[1:4]
    assert [n.targets[0].attr for n in nodes]==['mem_size','phys_base','virt_base']
    abi=plan['allocation_abi'];obj=SimpleNamespace(tba=SimpleNamespace(),
        mem_size=abi['ram_end']-abi['physical_base'],phys_base=abi['physical_base'])
    exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+':three-field-prefix','exec'),{'self':obj})
    return dict(vars(obj.tba)),dict(source=str(source),function='HV._write_boot_args',
        first_line=nodes[0].lineno,last_line=nodes[-1].lineno,source_commit=loader.PIN,
        executed_original_assignments=3,final_BootArgs_published=False)

def cases(plan):
    cases=[]
    for label,profile in [('aligned',plan),('identity-crosses-32MiB',loader.plan_loader(heap_top=0x3001910000,ram_end=0x3010000000))]:
        fields,proof=source_fields(profile)
        raw=struct.pack('<HHIQQQ',2,0,0,fields['virt_base'],fields['phys_base'],fields['mem_size'])
        cases.append(dict(name=label,plan=profile,image_load_base=profile['memory_map']['SPTM-ro'][0],
            bootargs_address=profile['allocation_abi']['ram_end']-0x4000,partial_bootargs=raw.hex(),
            fields=fields,field_source=proof,CPU_context=dict(model='Unicorn2.1.4 ARM64_MAX',current_EL=1,
                PSTATE=0x5,SCTLR_EL1=0,normal_physical_RAM=True,native_observation=False),
            semantic_scope='real physical entry; independent C covers linked6B0D0..6B374 only',
            native_boot_admission=False,final_loader_handoff=False,table_producer_expected=True))
    original=cases[0]
    for label,raw,CPU,stop in [
        ('unknown-native-CPU',original['partial_bootargs'],None,0x6b000),
        ('missing-BootArgs-mem-size',original['partial_bootargs'][:48],original['CPU_context'],0x6b098),
        ('revision3-debug-pointer-unknown',(struct.pack('<Q',3)+bytes.fromhex(original['partial_bootargs'])[8:]).hex(),original['CPU_context'],0x6b01c)]:
        c=copy.deepcopy(original);c.update(name=label,partial_bootargs=raw,CPU_context=CPU,table_producer_expected=False,expected_stop=B+stop);cases.append(c)
    return cases

def original(c,out):
    reader=LoaderBacking(c['plan']);base=c['image_load_base'];entry=physical(c,B+FIRST);boundary=physical(c,B+END)
    args=bytes.fromhex(c['partial_bootargs']);reader.write(c['bootargs_address'],args)
    machine=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM);machine.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    machine.reg_write(A.UC_ARM64_REG_PSTATE,0x5);machine.cpr_write(3,0,1,0,0,0)
    assert machine.cpr_read(3,0,1,0,0)==0
    size=c['plan']['images']['SPTM']['image_size']
    machine.mem_map(base,size);machine.mem_write(base,reader.read(base,size))
    machine.mem_map(c['bootargs_address'],0x1000);machine.mem_write(c['bootargs_address'],args)
    registers=[0x66110000+j for j in range(31)];registers[0]=c['bootargs_address']
    for i,v in enumerate(registers[:29]):machine.reg_write(A.UC_ARM64_REG_X0+i,v)
    # X29/X30 use their named Unicorn constants; their IDs are not contiguous.
    machine.reg_write(A.UC_ARM64_REG_FP,registers[29]);machine.reg_write(A.UC_ARM64_REG_LR,registers[30])
    machine.reg_write(A.UC_ARM64_REG_SP,0x77770000)
    accesses=[];fetches=[];sysops=[];strict=[];fault_frame=None;reached=False
    decoder=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    code={i.address:(bytes(i.bytes),i.mnemonic,i.op_str)for lo,n in [(base+FIRST-0x4000,4),(base+0x67000,END-0x6b000)]
          for i in decoder.disasm(reader.read(lo,n),lo)}
    def frame():
        return dict(pc=machine.reg_read(A.UC_ARM64_REG_PC),x=[machine.reg_read(A.UC_ARM64_REG_X0+i)for i in range(29)]+[
            machine.reg_read(A.UC_ARM64_REG_FP),machine.reg_read(A.UC_ARM64_REG_LR)],sp=machine.reg_read(A.UC_ARM64_REG_SP),
            nzcv=machine.reg_read(A.UC_ARM64_REG_NZCV),PSTATE=machine.reg_read(A.UC_ARM64_REG_PSTATE),
            VBAR_EL1=machine.cpr_read(3,0,12,0,0),SCTLR_EL1=machine.cpr_read(3,0,1,0,0))
    def stop(status,pc,address,width,reason):
        nonlocal fault_frame
        if strict:return
        strict.append([status,pc,address,width,reason]);fault_frame=frame();fault_frame['pc']=pc;machine.emu_stop()
    def instruction(u,pc,n,_):
        nonlocal reached
        if pc==boundary:reached=True;u.emu_stop();return
        if pc not in code:stop(4,pc,pc,n,'outside bound entry producer');return
        raw,mnemonic,operands=code[pc]
        actual=reader.read(pc,4);assert bytes(u.mem_read(pc,4))==actual==raw
        if c['CPU_context']is None and mnemonic in ('mrs','msr'):
            stop(3,pc,int.from_bytes(raw,'little'),0,'native entry CPU/system-register context missing');return
        fetches.append([pc,raw.hex()])
        if mnemonic in ('mrs','msr'):
            sysops.append(dict(pc=pc,word=raw.hex(),mnemonic=mnemonic,operands=operands,execution='actual Unicorn instruction'))
    def memory(u,kind,address,width,value,_):
        pc=u.reg_read(A.UC_ARM64_REG_PC)
        try:
            if kind==unicorn.UC_MEM_READ:
                raw=reader.read(address,width);assert bytes(u.mem_read(address,width))==raw;mode='r'
            else:
                raw=(value&((1<<(8*width))-1)).to_bytes(width,'little');reader.write(address,raw);mode='w'
            accesses.append([mode,pc,address,width,raw.hex()])
        except Unbacked as e:stop(1 if kind==unicorn.UC_MEM_READ else 2,pc,e.address,e.width,e.reason)
    def invalid(u,kind,address,width,value,_):
        stop(1 if kind in (unicorn.UC_MEM_READ_UNMAPPED,unicorn.UC_MEM_FETCH_UNMAPPED)else 2,
            u.reg_read(A.UC_ARM64_REG_PC),address,width,'unmapped physical input');return False
    machine.hook_add(unicorn.UC_HOOK_CODE,instruction)
    machine.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,memory)
    machine.hook_add(unicorn.UC_HOOK_MEM_INVALID,invalid)
    error=None
    try:machine.emu_start(entry,0,count=200000)
    except unicorn.UcError as e:
        error=str(e)
        if not strict:raise
    final=fault_frame or frame()
    assert reached or strict,('instruction budget',hex(final['pc']))
    table_accesses=[row for row in accesses if physical(c,B+TABLES)<=row[1]<boundary]
    table_regions=[dict(name='identity-and-scratch',address=base+0xc000,length=0x10000),
                   dict(name='linear-root-and-scratch',address=base+0xa8000,length=0x10000)]
    for row in table_regions:row['data']=reader.read(row['address'],row['length']).hex()
    if strict and fetches and fetches[-1][0]==strict[0][1]:fetches.pop()
    result=dict(name=c['name'],frame=final,reached_table_boundary=reached,status=strict[0][0]if strict else 0,
        strict=strict,trace=fetches,executed_original_words=len(fetches),accesses=accesses,table_accesses=table_accesses,
        architecture_operations=sysops,table_regions=table_regions,overlays=reader.state()['overlays'],unicorn_error=error,
        source_loader_physical_fetches=True,CPU_context=c['CPU_context'],native_boot_admission=False,
        MMU_enabled=False,table_barrier_executed=False)
    reader.close();compressed(out/(c['name']+'-target.json.gz'),result);return result

def build(out):
    out.mkdir(exist_ok=True);so=out/'reference.so';source=HERE/'sptm_entry_tables.c'
    for path in (source,HERE/'sptm_entry_tables.h'):
        snapshot=out/path.name
        if not snapshot.exists():snapshot.write_bytes(path.read_bytes())
        assert snapshot.read_bytes()==path.read_bytes(),'changed C requires another --reference-name'
    if not so.exists():
        p=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(source),'-o',str(so)],capture_output=True,text=True)
        (out/'build.log').write_text(p.stdout+p.stderr);assert not p.returncode,p.stderr
    lib=C.CDLL(str(so.resolve()));lib.vm_sptm_entry_tables_reference.argtypes=[C.POINTER(Bus),U,U,U,U,C.POINTER(Result)]
    return lib

def reference(lib,c):
    reader=LoaderBacking(c['plan']);reader.write(c['bootargs_address'],bytes.fromhex(c['partial_bootargs']))
    accesses=[];strict=[]
    @Read
    def read(_,pc,address,width,out):
        try:raw=reader.read(address,width)
        except Unbacked as e:strict.append([1,pc,e.address,e.width,e.reason]);return 0
        out[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,address,width,raw.hex()]);return 1
    @Write
    def write(_,pc,address,width,value):
        raw=(value&((1<<(8*width))-1)).to_bytes(width,'little')
        try:reader.write(address,raw)
        except Unbacked as e:strict.append([2,pc,e.address,e.width,e.reason]);return 0
        accesses.append(['w',pc,address,width,raw.hex()]);return 1
    @Action
    def action(_,kind,pc,operand,out):strict.append([3,pc,operand,kind,'table body has no architecture operation']);return 0
    bus=Bus(None,read,read,write,action);r=Result();f=c['fields']
    lib.vm_sptm_entry_tables_reference(C.byref(bus),c['image_load_base'],f['virt_base'],f['phys_base'],f['mem_size'],C.byref(r))
    result={name:getattr(r,name)for name,_ in r._fields_};regions=[]
    for name,offset in [('identity-and-scratch',0xc000),('linear-root-and-scratch',0xa8000)]:
        address=c['image_load_base']+offset;regions.append(dict(name=name,address=address,length=0x10000,data=reader.read(address,0x10000).hex()))
    saved=dict(result=result,accesses=accesses,strict=strict,table_regions=regions,overlays=reader.state()['overlays'],
        C_input='independent source-loader files and original public-source memory-field assignments; table body internal ABI',target_RAM_imported=False)
    reader.close();return saved

def walk(reader,root,va):
    """Read actual produced descriptors; no precomputed regional translation."""
    table=root;path=[]
    for level,shift in ((1,36),(2,25),(3,14)):
        slot=table+((va>>shift)&0x7ff)*8;descriptor=int.from_bytes(reader.read(slot,8),'little')
        path.append(dict(level=level,slot=slot,descriptor=descriptor))
        if descriptor&1==0:return None,path
        if level==2 and descriptor&3==1:
            return (descriptor&0xfffffe000000)|(va&0x1ffffff),path
        assert descriptor&3==3,(level,hex(descriptor))
        table=descriptor&0xffffffffc000
        if level==3:return table|(va&0x3fff),path
    raise AssertionError('walk exhausted')

def compare(c,t,g,out):
    r=g['result'];errors=[];difference={}
    if t['table_accesses']!=g['accesses']:
        ta,ga=t['table_accesses'],g['accesses'];i=next((j for j,(x,y)in enumerate(zip(ta,ga))if x!=y),min(len(ta),len(ga)))
        difference=dict(index=i,original=ta[max(0,i-2):i+6],C=ga[max(0,i-2):i+6],counts=[len(ta),len(ga)]);errors.append('ordered table accesses')
    if t['table_regions']!=g['table_regions']:errors.append('complete table storage bytes')
    if t['strict']or g['strict']or r['status']or r['stop']!=t['frame']['pc']:errors.append('boundary')
    for n,i in [('virt_base',22),('phys_base',23),('mem_size',24),('root0',25),('root1',26)]:
        if r[n]!=t['frame']['x'][i]:errors.append(n)
    if 'exit_nzcv'in r and r['exit_nzcv']!=t['frame']['nzcv']:errors.append('exit_nzcv')
    checks=[];reader=LoaderBacking(c['plan'])
    try:
        # Reconstruct only this independently produced C state, never target RAM.
        for span in g['overlays']:reader.write(span['address'],bytes.fromhex(span['data']))
        for pa in (r['identity_base'],r['identity_base']+0x4000,physical(c,B+0x6b000)):
            result,path=walk(reader,r['root0'],pa);assert result==pa
            checks.append(dict(kind='identity',VA=pa,PA=result,path=path))
        for row in c['plan']['rows']:
            if not row['length']or row['name']=='DeviceTree':continue
            for offset in sorted({0,max(0,row['length']-8)}):
                pa=row['base']+offset;va=(pa-c['fields']['phys_base']+c['fields']['virt_base'])&M
                result,path=walk(reader,r['root1'],va);assert result==pa
                data=reader.read(result,min(8,row['length']-offset))
                checks.append(dict(kind='linear-source-bytes',name=row['name'],VA=va,PA=result,data=data.hex(),path=path))
        # Adjacent pages outside the deliberately two-page identity span stay invalid.
        for pa in (r['identity_base']-0x4000,r['identity_base']+0x8000):
            result,path=walk(reader,r['root0'],pa);assert result is None
            checks.append(dict(kind='identity-outside-produced-span',VA=pa,PA=None,path=path))
    finally:reader.close()
    save(out/(c['name']+'-difference.json'),dict(errors=errors,accesses=difference))
    save(out/(c['name']+'-walks.json'),checks)
    assert not errors,(c['name'],errors,difference)
    return dict(name=c['name'],status='PASS',new_original_words=t['executed_original_words'],table_accesses=len(g['accesses']),
        table_storage_bytes=sum(row['length']for row in t['table_regions']),physical_descriptor_walks=len(checks),result=r)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--plan',type=Path,default=loader.RESULT_ROOT/'sptm-loader-plan/large-prefix.json')
    p.add_argument('--output',type=Path,default=loader.RESULT_ROOT/'sptm-entry-tables');p.add_argument('--targets-only',action='store_true')
    p.add_argument('--reference-name',default='C');a=p.parse_args()
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
    if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
        hypothesis='actual physical SPTM entry produces its own initial identity and linear tables from original public-source BootArgs memory fields',
        expected='aligned and identity32MiB-crossing profiles match independently implemented table writes/bytes and physical walks; unknown CPU/BootArgs fields stop at actual consuming instruction',
        reject='borrowed main-mapping roots, old LAB RAM, target outputs used as C inputs, unknown fields read as zero, or MMU/handoff completion claims'))
    ip=out/'inputs.json.gz'
    if not ip.exists():compressed(ip,cases(load(a.plan)))
    inputs=load(ip);targets=[]
    for c in inputs:
        path=out/(c['name']+'-target.json.gz');t=load(path)if path.exists()else original(c,out);targets.append(t)
        print(dict(name=c['name'],executed_original_words=t['executed_original_words'],stop=hex(t['frame']['pc']),strict=t['strict']),flush=True)
    if a.targets_only:return
    co=out/a.reference_name;lib=build(co);checks=[]
    for c,t in zip(inputs,targets):
        if c['table_producer_expected']:
            cp=co/(c['name']+'-C.json.gz')
            if not cp.exists():compressed(cp,reference(lib,c))
            checks.append(compare(c,t,load(cp),co))
        else:
            assert t['strict']and t['frame']['pc']==physical(c,c['expected_stop'])
            assert not t['table_accesses']
            checks.append(dict(name=c['name'],status='PASS_STRICT_ORIGINAL_PREFIX',new_original_words=t['executed_original_words'],strict=t['strict']))
    result=dict(status='PASS_PHYSICAL_SPTM_ENTRY_TABLES',cases=checks,new_original_words=sum(t['executed_original_words']for t in targets),
        C_semantic_scope='linked6B0D0..6B374 table body only; earlier standard CPU instructions executed by original Unicorn',
        source_loader_physical_fetches=True,old_passed_scopes_reexecuted=0,original_targets_saved_before_C=True,
        MMU_enabled=False,DSB_executed=False,final_loader_handoff=False,native_boot_admission=False)
    save(co/'checks.json',result);save(out/'checks.json',result);print(dict(status=result['status'],cases=len(checks),new_original_words=result['new_original_words']))

if __name__=='__main__':main()
