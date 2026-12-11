"""Real PE BootArgs publisher and new archived-DT config method input branch."""
import argparse,ast,gzip,json,struct,types
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import driver_config_native as native

collections,dt,registry,ctor,s,B=native.collections,native.dt,native.registry,native.ctor,native.s,native.B
LAB='same H11 lifecycle Bus real PE pointer publisher and explicit verified empty command-line component input'
BOOT=0x1230000


def save(path,state,frame,**extra):
    with gzip.open(path,'wt') as stream:json.dump(dict(LAB=LAB,frame=frame,memory=s.blocks(state.memory),trace=state.trace,
        written_ranges=state.snapshot_written(),keys={k:list(map(hex,v)) for k,v in dt.start.init.KEYS.items()},**extra),stream,separators=(',',':'))


def load(path):return types.FunctionType(registry.load.__code__,dict(registry.load.__globals__,LAB=LAB))(path)


def restore(path):
    saved,state,frame=load(path)
    _,_,_,code=native.restore(path.parent.parent/'ane-driver-config-native/current.json.gz')
    code.update((r['pc'],bytes.fromhex(r['bytes'])) for r in json.loads((path.parent/'source.json').read_text())['new_words'])
    # A saved native dependency probe is evidence, not executable service code.
    # Re-admitting its lock implementation would mix the detached acquire ABI
    # with a native unlock and incorrectly enter the target's panic path.
    for lo,hi in [(0x8026c54,0x8026e40),(0x85c0828,0x85c0d00),
                  (0x802dc10,0x802dd54),(0x802e72c,0x802e8ac)]:
        for pc in range(B+lo,B+hi,4):code.pop(pc,None)
    for pc in (B+0x8026000,B+0x85c0000):code.setdefault(pc,b'')
    return saved,state,frame,code


def restore_original_live(path):
    """Current Bus plus the separate original start/config pending Frame.

    The complete new configuration method has already changed this Bus. The
    original live call remains paused at its recorded registry lock boundary.
    Only its Frame is read here; no ancestor memory is imported.
    """
    saved,state,_,code=restore(path)
    with gzip.open(path.parent/'original-config-after-boot-input.json.gz','rt') as stream:pending=json.load(stream)
    assert pending['LAB']==LAB and pending['frame']['pc']==B+0x802dc28
    return saved,state,pending['frame'],code


class Session(native.Session):
    _call=types.FunctionType(dt.start.Session.call.__code__,dict(dt.start.Session.call.__globals__,save=save,load=load),argdefs=dt.start.Session.call.__defaults__)
    def __init__(self,context,output):
        resumed=context.pop('resumed',False)
        super().__init__(context,output)
        old=context['parent'];self.services=list(old['services']);self.pool=dict(old['pool'])
        self.parent=dict(checkpoint='ane-driver-config-native/current.json.gz',consumer_frame=context['consumer'],driver=ctor.OBJECT,
            provider=dt.start.PROVIDER,original_start_config_pending=True)
        self.next_address=0x1240000;self.allocations=[];self.metadata=[];self.static=[]
        if 0x1200000 not in self.state.memory:self.grant(0x1200000,0x10000,'new PE/DT helpers; original pending start/config stack retained')
        self.constructor_scope.update(services=self.services,fresh=lambda pc,regs=None,sp=None:self.fresh(pc,regs,sp=0x120bf00))
        if resumed:
            self.parent=old['parent'];self.services=old['services'];self.pool=old['pool'];self.allocations=old['allocations'];self.metadata=old['metadata']
            self.constructor_scope['services']=self.services
            self.next_address=max([0x1240000]+[r['address']+((r['size']+0xfff)&~0xfff) for r in self.allocations])
            self.rows=json.loads((output/'checks.json').read_text())['phases'];self.index=len(self.rows)
            self.static=context['previous_source']['static']
        context['resumed']=resumed
    def fresh(self,pc,regs=None,sp=0x120ef00):return registry.fresh(self.base,B+pc,regs,sp)
    def materialize(self,address,width,pc):
        field=next((a for a in range(address-7,address+width) if a in self.context['fixups']),None)
        if field is not None and B+0x7a91100<=field<B+0x7a912d0:
            f=self.context['fixups'][field];assert (f['auth'],f['key'],f['addrdiv'])==(1,0,1)
            data=s.qarma.sign_canonical48(f['target'],s.blend(field,f['diversity']),*dt.start.init.KEYS['IA'],algorithm='qarma5',version='base').to_bytes(8,'little')
            for j,byte in enumerate(data):
                assert self.state.memory.get(field+j,byte)==byte
                self.state.memory[field+j]=byte;self.readonly[field+j]=byte
            self.static.append(dict(address=hex(field),data_hex=data.hex(),fixup=f));return True
        return super().materialize(address,width,pc)
    def drive(self,label,frame,boundary=ctor.RETURN):
        for index in range(100):
            r=super().drive(label+' new '+str(index),frame,boundary);stop=r['stop']
            if stop['kind']=='write_storage' and stop['pc']==B+0x815c258 and stop['address']==B+0xabf8468:
                self.grant(stop['address'],stop['width'],'actual chip_revision component DT-root publisher output');frame=r['frame'];continue
            if stop['kind']=='instruction_budget':frame=r['frame'];continue
            if stop['kind']=='system_register' and stop['pc']==B+0x802dc28:
                self.context['bind'](B+0x802dcac,B+0x802dcbc)
                self.services.append(dict(service='existing finite detached single-thread registry rwlock method-return ABI after actual prologue',
                    native_stop=stop,native_frame=r['frame'],lock=r['frame']['x'][19],epilogue=B+0x802dcac,
                    source='same registry method service as driver_device_tree.Session.drive; native CPU/thread lock path retained'))
                frame=registry.stepped(r,B+0x802dcac,{0:0});continue
            if stop['kind']=='memory' and stop['address']==B+0xaba16f8:
                self.grant(B+0xaba16f8,40,'fresh OSData static metadata declaration storage before first object')
                self.context['bind'](B+0x85870ac)
                made=self.drive('full original OSData static metadata constructor',self.fresh(0x85870ac,sp=0x120af00))
                assert made['stop']==dict(kind='returned',pc=ctor.RETURN),made['stop']
                self.metadata.append(dict(name='OSData',address=B+0xaba16f8,constructor=B+0x85870ac))
                save(self.output/'OSData-static-constructed.json.gz',self.state,made['frame'],pending_consumer_frame=r['frame'])
                frame=r['frame'];continue
            if stop['kind']=='memory' and stop['address']==B+0x7a91228:
                assert registry.number(self.state,B+0xab3f41a,1)==0x40
                raw=bytes(self.context['image'].raw_byte(stop['address']+j) for j in range(8));assert raw==bytes(8)
                self.input(stop['address'],8,0,'OSData_zone cold null declaration under retained tracking skip-zone branch')
                frame=r['frame'];continue
            if stop['kind']=='memory' and stop['pc']==B+0x8586bf4 and stop['address']==B+0xaba410c:
                self.input(stop['address'],4,1,'existing detached superclass instance-count ABI for target-declared OSData parent aba40e8; live counter not imported')
                frame=r['frame'];continue
            if stop['kind']=='memory' and stop['pc']==B+0x85fb184 and stop['address'] in (B+0xaba40f8,16):
                self.services.append(dict(service='finite class-lineage value ABI OSData -> target-declared OSObject -> NULL root superclass',
                    source='public OSData : OSObject and OSObject::superClass=NULL; no root metadata RAM supplied',native_stop=stop))
                frame=registry.stepped(r,B+0x85fb188,{0:0});continue
            if stop['kind']=='memory' and stop['pc']==B+0x861fa94 and stop['address']==B+0xaba1720:
                address=self.construct('dictionary')
                self.services.append(dict(service='reused matching_service actual dictionary constructor at missing metaclass allocation return',
                    native_stop=stop,value=address,resume_pc=B+0x861fab8))
                frame=registry.stepped(r,B+0x861fab8,{0:address});continue
            if stop['kind']=='memory' and stop['pc']==B+0x861fa1c and stop['address']==B+0xaba2c60:
                self.context['bind'](B+0x861a2f8,B+0x861a30c)
                made=self.drive('actual IOService initialize IONameMatch publisher component',self.fresh(0x861a2f8,sp=0x1208f00),boundary=B+0x861a30c)
                assert made['stop']==dict(kind='returned',pc=B+0x861a30c),made['stop']
                self.services.append(dict(service='actual IONameMatch component writer from IOService initialize; not complete service initialization',
                    writer=B+0x861a308,global_address=B+0xaba2c60,value=registry.number(self.state,B+0xaba2c60)))
                frame=r['frame'];continue
            return r
        raise RuntimeError('new producer budget')


def build(kernel,q,output,resume=False):
    parent,state,consumer,code=restore(output/'current.json.gz') if resume else native.restore(q/'ane-driver-config-native/current.json.gz')
    if not resume:assert consumer['pc']==B+0x870135c
    kc=ctor.KC(kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    _,parsed,image,fixups=registry.image_binding(kernel)
    previous=json.loads((output/'source.json').read_text()) if resume else {}
    words={r['pc']:r for r in previous.get('new_words',[])};functions=previous.get('functions',[])
    def bind(entry,end=None):
        if end is None:
            _,section=kc.word(entry);fn=kc.function(entry,section['member']);assert fn,hex(entry)
            end=int(fn['end'],16)
        rows=[]
        for pc in range(entry,end,4):
            raw,section=kc.word(pc);assert raw is not None;i=next(cs.disasm(raw,pc))
            row=dict(pc=pc,bytes=raw.hex(),op=i.mnemonic,operands=i.op_str,member=section['member'])
            words[pc]=row;code[pc]=raw;rows.append(row)
        functions.append(dict(entry=hex(entry),end=hex(end),words=rows))
    return dict(parent=parent,state=state,consumer=consumer,code=code,kc=kc,image=image,parsed=parsed,fixups=fixups,words=words,
        functions=functions,bind=bind,resumed=resume,previous_source=previous)


def attach_services(session):
    context=session.context;original={}
    for name,entry in [('find',B+0x85c0828),('insert',B+0x85c0bac)]:
        fn=context['kc'].function(entry,'com.apple.kernel');old=dict(context['code']);context['bind'](entry,int(fn['end'],16))
        original[name]={pc:raw for pc,raw in context['code'].items() if entry<=pc<int(fn['end'],16)}
        context['code'].clear();context['code'].update(old)
    tree=ast.parse(Path(dt.__file__).read_text());runner=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='run')
    wrapper=next(n for n in runner.body if isinstance(n,ast.FunctionDef) and n.name=='drive')
    def retain_found_symbol(value):
        before=registry.number(session.state,value+8,4)
        kept=session.component_call('actual found-symbol native CAS retain suffix',
            session.fresh(0x85c0ac0,{21:value},sp=0x120bf00),boundary=B+0x85c0ae8,override=session.code|original['find'])
        assert kept['stop']==dict(kind='returned',pc=B+0x85c0ae8),kept['stop']
        after=registry.number(session.state,value+8,4);assert after==(before+1)&0xffffffff
        session.services.append(dict(service='finite pool lookup hit original native CAS retain before method return',symbol=value,before=before,after=after,writer=hex(B+0x85c0adc)))
    class RetainHit(ast.NodeTransformer):
        def visit_Assign(self,node):
            if isinstance(node.value,ast.Call) and ast.unparse(node.value.func)=='session.pool.get':
                return [node,*ast.parse('if value: retain_found_symbol(value)').body]
            return node
    wrapper=RetainHit().visit(wrapper)
    scope=dict(vars(dt),session=session,find=original['find'],insert=original['insert'],outer_drive=session.drive,retain_found_symbol=retain_found_symbol)
    exec(compile(ast.fix_missing_locations(ast.Module(body=[wrapper],type_ignores=[])),str(dt.__file__)+':unchanged-intern','exec'),scope)
    native_tree=ast.parse(Path(native.__file__).read_text());runner=next(n for n in native_tree.body if isinstance(n,ast.FunctionDef) and n.name=='run')
    wrapper=next(n for n in runner.body if isinstance(n,ast.FunctionDef) and n.name=='drive')
    scope=dict(vars(native),session=session,intern_drive=scope['drive'])
    exec(compile(ast.fix_missing_locations(ast.Module(body=[wrapper],type_ignores=[])),str(native.__file__)+':unchanged-finite-release-log-services','exec'),scope)
    session.drive=scope['drive']


def persist(session,result,**extra):
    output=session.output;context=session.context
    completed=extra.get('stage')=='new_DT_config_method' and result['stop']==dict(kind='returned',pc=ctor.RETURN)
    if extra.get('stage')=='new_DT_config_method':extra['new_DT_config_returned']=completed
    save(output/'current.json.gz',session.state,result['frame'],parent=session.parent,services=session.services,pool=session.pool,
        allocations=session.allocations,metadata=session.metadata,result={k:v for k,v in result.items() if k!='memory'},**extra)
    source=dict(kernel=str(context['kc'].path),parent='ane-driver-config-native/current.json.gz',new_words=list(context['words'].values()),
        functions=context['functions'],static=session.static,
        method_ABI='PE_init_platform(0,sparse BootArgs); archived DT parser globals/chip_revision component; provider setProperty(bytes); new full initializeANESoCConfig on separate stack',
        accepted_device_fact=dict(source='STATE; Q/device-dvt-21G93-*/dvt.json native stackshot',boot_args='',page_size=16384,kernel='10063.142.1~1'),
        inherited_function_services='driver_config_native.run.drive and driver_device_tree.run.drive exact code; same Bus logical pool')
    (output/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (output/'target.asm').write_text('\n'.join(hex(r['pc'])+' '+r['bytes']+' '+r['op']+' '+r['operands'] for r in context['words'].values())+'\n')
    checks=dict(status='FULL_CONFIG_METHOD_RETURNED' if completed else 'NEW_BOUNDARY',instructions=sum(r['instructions'] for r in session.rows),phases=session.rows,stop=result['stop'],old_inputs_reexecuted=0,**extra)
    (output/'checks.json').write_text(json.dumps(checks,indent=2)+'\n');print(json.dumps(checks|dict(phases=len(session.rows)),indent=2))


def project_tree(path):
    file=ctor.ROOT/'research/sptm_startup_memory/device_tree.py'
    node=next(n for n in ast.parse(file.read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='project_template')
    ns=dict(struct=struct);exec(compile(ast.fix_missing_locations(ast.Module(body=[node],type_ignores=[])),str(file)+':unchanged-projection','exec'),ns)
    return ns['project_template'](path.read_bytes())


def dt_branch(session,q):
    context=session.context;original_frame=context['consumer']
    save(session.output/'original-config-platform-pending.json.gz',session.state,original_frame,parent=session.parent)
    path=ctor.ROOT.parent/'recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload'
    blob,changes,nodes=project_tree(path);armio=nodes['/device-tree/arm-io'];props=nodes['/device-tree/arm-io/ane']
    assert props['compatible']==b'ane,t8132exclave\0' and props['ane-type']==bytes.fromhex('00010000')
    # These are component parser input addresses, not device physical or live
    # boot_args DT fields. The full PE Frame at BOOT+60 remains missing.
    address=0x1400000
    assert all(address+j not in session.state.memory for j in range(len(blob)))
    session.state.memory.update((address+j,b) for j,b in enumerate(blob))
    session.services.append(dict(service='archived DT parser input; software address component ABI',path=str(path),address=address,
        length=len(blob),projection=changes,known_ane_type=props['ane-type'].hex(),known_chip_revision=armio.get('chip-revision',b'').hex()))
    for output,width in [(B+0x7ad53d8,8),(B+0x7ad53e0,8),(B+0x7ad53e8,8),(B+0x7ad53f0,4)]:
        session.grant(output,width,'actual inlined SecureDTInit global publisher output')
    ready=session.drive('real inlined SecureDTInit parameter ABI and global publication',
        session.fresh(0x8702f2c,{8:address,9:len(blob),22:B+0x7ad5000,23:B+0x7ad5000}),boundary=B+0x8702f60)
    assert ready['stop']==dict(kind='returned',pc=B+0x8702f60)
    # Target chip_revision producer from ml_parse_cpu_topology. Its inputs are
    # the actual SecureDT globals above, and original X22/X23 caller bases.
    context['bind'](B+0x815c240,B+0x815c304)
    for entry in (0x815c35c,0x815c36c,0x815c37c):context['bind'](B+entry,B+entry+16)
    session.grant(B+0x7a65270,4,'actual topology_info.chip_revision writer output storage')
    made=session.drive('actual topology chip_revision reader and publisher component',
        session.fresh(0x815c240,{22:B+0x7ad5000,23:B+0x7ad5000}),boundary=B+0x815c304)
    if made['stop']!=dict(kind='returned',pc=B+0x815c304):return made,dict(stage='chip_revision')
    return after_chip(session,q,original_frame,made)


def after_chip(session,q,original_frame,made):
    context=session.context
    _,_,nodes=project_tree(ctor.ROOT.parent/'recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload')
    armio=nodes['/device-tree/arm-io'];props=nodes['/device-tree/arm-io/ane']
    assert registry.number(session.state,B+0x7a65270,4)==int.from_bytes(armio['chip-revision'],'little')
    save(session.output/'DT-chip-revision-published.json.gz',session.state,made['frame'],pending_original_config_frame=original_frame)
    original=session.drive('original empty-provider config after actual chip_revision publisher',original_frame,boundary=B+0x8eb3170)
    save(session.output/'original-config-after-boot-input.json.gz',session.state,original['frame'],result=original,
        original_config_returned=original['stop']==dict(kind='returned',pc=B+0x8eb3170))
    # Import the archived bytes through the real public setProperty(bytes,n)
    # producer; it creates OSData and interns/inserts into this provider table.
    session.input(0x1450000,4,int.from_bytes(props['ane-type'],'little'),'archived DT /arm-io/ane ane-type content input')
    importer=context['fixups'][B+0x7b3ed90+0xe8]['target'];context['bind'](importer)
    made=session.drive('full target provider setProperty bytes real OSData import',
        session.fresh(importer-B,{0:dt.start.PROVIDER,1:B+0x731d410,2:0x1450000,3:4},sp=0x1209f00))
    if made['stop']!=dict(kind='returned',pc=ctor.RETURN):return made,dict(stage='property_import',original_config_returned=original['stop']==dict(kind='returned',pc=B+0x8eb3170))
    return after_import(session,original['frame'],made)


def after_import(session,original_frame,made):
    assert made['frame']['x'][0]==1
    save(session.output/'provider-ane-type-imported.json.gz',session.state,made['frame'],pending_original_start_frame=original_frame)
    config=session.drive('new full initializeANESoCConfig method ABI with changed real provider properties',
        session.fresh(0x8eb1904,{0:ctor.OBJECT},sp=0x120cf00))
    return config,dict(stage='new_DT_config_method',original_config_returned=original_frame['pc']==B+0x8eb3170,new_DT_config_method=True,
        new_DT_config_returned=config['stop']==dict(kind='returned',pc=ctor.RETURN))


def run(kernel,q,output,resume=False,stage='pe'):
    assert (output/'experiment.json').exists()
    context=build(kernel,q,output,resume);session=Session(context,output);attach_services(session)
    if stage=='dt':
        assert resume
        r,extra=dt_branch(session,q);persist(session,r,**extra);return
    if resume:
        phase=context['parent'].get('stage')
        if phase=='chip_revision':
            r=session.drive('resume actual chip_revision producer',context['consumer'],boundary=B+0x815c304)
            original_frame=load(output/'original-config-platform-pending.json.gz')[2]
            if r['stop']==dict(kind='returned',pc=B+0x815c304):r,extra=after_chip(session,q,original_frame,r)
            else:extra=dict(stage=phase)
        elif phase=='property_import':
            r=session.drive('resume full provider OSData property importer',context['consumer'])
            original_frame=load(output/'original-config-after-boot-input.json.gz')[2]
            if r['stop']==dict(kind='returned',pc=ctor.RETURN):r,extra=after_import(session,original_frame,r)
            else:extra=dict(stage=phase)
        else:
            r=session.drive('continue new PE/boot-input and config branch',context['consumer'],boundary=ctor.RETURN if phase=='new_DT_config_method' else B+0x8eb3170)
            extra=dict(stage=phase) if phase else {}
        persist(session,r,**extra);return
    # Exact target code from the already located PE publisher, not its RAM.
    context['bind'](B+0x8702e2c)
    pe=session.drive('actual PE_init_platform first native input boundary',session.fresh(0x8702e2c,{0:0,1:BOOT},sp=0x1207f00))
    assert pe['stop']==dict(kind='memory',pc=B+0x8702e60,address=B+0x7ad54c8,width=4,first_missing=B+0x7ad54c8)
    save(output/'native-PE-initialized-missing.json.gz',session.state,pe['frame'],pending_config_frame=context['consumer'],result=pe)
    session.input(B+0x7ad54c8,4,0,'explicit fresh PE component initialized=false branch input; device live PE state not imported')
    for address,width in [(B+0x7ad54b8,4),(B+0x7ad5568,8)]:session.grant(address,width,'actual PE publisher destination storage')
    # Sparse component container: exactly the confirmed empty CommandLine byte.
    assert all(BOOT+j not in session.state.memory for j in range(0x500))
    session.input(BOOT+0x6c,1,0,'accepted native stackshot empty boot_args content; software container address ABI')
    made=session.drive('real PE pointer publisher component branch',pe['frame'],boundary=B+0x8702eb4)
    assert made['stop']==dict(kind='returned',pc=B+0x8702eb4)
    assert registry.number(session.state,B+0x7ad5568)==BOOT
    save(output/'PE-pointer-published.json.gz',session.state,made['frame'],pending_config_frame=context['consumer'],result=made,
        software_container=BOOT,only_content_field='CommandLine+6c one NUL byte',native_full_PE_init_complete=False)
    # Preserve its next actual unknown field. No DT pointer/length/video/base
    # fields are supplied to make a full platform initialization succeed.
    strict=session.drive('original PE successor unknown boot_args field',made['frame'])
    save(output/'native-PE-successor-missing.json.gz',session.state,strict['frame'],pending_config_frame=context['consumer'],result=strict)
    r=session.drive('retained original config real empty aneType parser and successor',context['consumer'],boundary=B+0x8eb3170)
    persist(session,r,original_config_returned=r['stop']==dict(kind='returned',pc=B+0x8eb3170),new_DT_config_method=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('kernel','q','output'):p.add_argument('--'+key,type=Path,required=True)
    p.add_argument('--resume',action='store_true');p.add_argument('--stage',choices=['pe','dt'],default='pe')
    args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True);run(**vars(args))
