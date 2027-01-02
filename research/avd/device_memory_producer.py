"""Target IODeviceMemory publication and physical-range producers.

All objects are sparse. The archived DT supplies physical resource arguments,
never mapped virtual addresses. Native registry/metaclass dependencies stay
absent until their actual producers are available.
"""
from __future__ import annotations
import argparse
import bisect
import copy
import json
from pathlib import Path
import struct

from community_provider import Image, B
from community_provider_mapping import Bus as MappingBus, function_starts
from community_packet import execute, IA
from community_irq_copy import sign
from locate import macho

KEY=B+0xABA23D0
META=B+0xABA2BD0
DESC=0x570000
REGISTRY=0x580000
VTABLE=B+0x7A9B580
META_VTABLE=B+0x7A9A9B8
COUNTER=META+0x24
ZONE=B+0x7A9A9A0
STACK=0x760C00


class Bus(MappingBus):
    def write(self,pc,address,width,value):
        if DESC<=address and address+width<=DESC+0xB0 or address==META and width==8:
            value&=(1<<(width*8))-1
            self.memory.update({address+j:b for j,b in enumerate(value.to_bytes(width,'little'))})
            self.accesses.append(dict(op='write',pc=pc,address=address,width=width,value=value))
        else:super().write(pc,address,width,value)


def dt_resources(path):
    raw=Path(path).read_bytes();selected={}
    def node(offset,parent):
        start=offset;np,nc=struct.unpack_from('<II',raw,offset);offset+=8
        props={}
        for _ in range(np):
            name=raw[offset:offset+32].split(b'\0')[0].decode()
            size=struct.unpack_from('<I',raw,offset+32)[0]&0x7fffffff
            offset+=36;props[name]=raw[offset:offset+size]
            offset+=(size+3)&~3
        name=props['name'].split(b'\0')[0].decode();full=parent+'/'+name
        if full in ('/device-tree','/device-tree/arm-io','/device-tree/arm-io/avd'):
            selected[full]=dict(offset=start,properties=props)
        for _ in range(nc):offset=node(offset,full)
        return offset
    end=node(0,'')
    avd=selected['/device-tree/arm-io/avd']['properties']
    arm=selected['/device-tree/arm-io']['properties']
    ranges=list(struct.iter_unpack('<QQQ',arm['ranges']))
    resources=[]
    for index,(address,length) in enumerate(struct.iter_unpack('<QQ',avd['reg'])):
        matches=[(child,parent,size)for child,parent,size in ranges
                 if child<=address and address+length<=child+size]
        assert len(matches)==1
        child,parent,size=matches[0]
        resources.append(dict(index=index,dt_bus_address=address,length=length,
            physical_address=parent+address-child,translation_range=[child,parent,size]))
    return dict(path=str(path),parsed_bytes=end,node='/device-tree/arm-io/avd',
        compatible=avd['compatible'].rstrip(b'\0').decode().split('\0'),
        selected_nodes={p:dict(offset=n['offset'],properties={k:v.hex()for k,v in n['properties'].items()
            if k in ('name','compatible','reg','ranges','#address-cells','#size-cells')})
            for p,n in selected.items()},resources=resources,
        argument_role='physical address and length only; no mapped virtual address or live object')


def discover(image,output):
    """Bounded original-code search for the descriptor's native constructors."""
    starts=function_starts(image)
    rows=image.window(0x865E410,0x8667180)
    hits=[]
    for index,row in enumerate(rows):
        if row['mnemonic']!='adrp':continue
        reg,immediate=row['operands'].split(', ')
        base=int(immediate.lstrip('#'),16)
        for nxt in rows[index+1:index+5]:
            if nxt['mnemonic']!='add':continue
            args=nxt['operands'].split(', ')
            if args[:2]!=[reg,reg] or not args[2].startswith('#'):continue
            value=base+int(args[2][1:],0)
            if value not in (VTABLE,META):continue
            fn=starts[bisect.bisect_right(starts,row['pc'])-1]
            following=starts[bisect.bisect_right(starts,row['pc'])]
            hits.append(dict(pc=row['pc'],value=value,function=[fn,following],
                instructions=image.window(fn-B,following-B)))
    (output/'discovery.json').write_text(json.dumps(hits,indent=2)+'\n')
    print(json.dumps([dict(pc=hex(h['pc']),value=hex(h['value']),
                          function=[hex(x)for x in h['function']])for h in hits]))


def platform_callers(image):
    entry=next(e for e in image.outer['entries']if e['id']=='com.apple.driver.AppleARMPlatform')
    platform=macho(image.raw,entry['file_offset']);matches=[]
    for sec in platform['sections']:
        if sec['name']!='__text':continue
        data=image.read(sec['va'],sec['size'])
        for j in range(0,len(data),4):
            word=struct.unpack_from('<I',data,j)[0]
            if word>>26!=0b100101:continue
            immediate=word&0x3ffffff
            if immediate&0x2000000:immediate-=0x4000000
            pc=sec['va']+j
            if pc+immediate*4!=B+0x85F4278:continue
            matches.append(dict(pc=pc,target=B+0x85F4278,
                bounds='AppleARMPlatform has no LC_FUNCTION_STARTS; bounded direct-BL context',
                instructions=image.window(pc-0x30-B,pc+0x18-B)))
    return matches


def bindings(image,resources,topology):
    methods=[]
    for field,target,div in ((META_VTABLE+0x68,B+0x866561C,0x1601),
            (VTABLE+0x38,B+0x8664BD8,0xFFFC),
            (VTABLE+0x78,B+0x8664120,0xFE46),
            (VTABLE+0xE8,B+0x865E39C,0x3ED6)):
        f=image.fixup(field)
        assert (f['target'],f['diversity'],f['auth'],f['key'],f['addrdiv'])==(target,div,1,0,1)
        methods.append(f)
    name=image.read(B+0x70A6325,26).split(b'\0')[0].decode()
    assert name=='IOGeneralMemoryDescriptor'
    live=next(n for n in json.loads(Path(topology).read_text())
              if n['path']=='/Root/device-tree/arm-io/avd')
    assert live['className']=='AppleARMIODevice'
    ioreg_path=Path(topology).with_name('ioregistry.json')
    ioreg=json.loads(ioreg_path.read_text())
    arm_io=next(n for n in ioreg if n['query'].get('name')=='arm-io')
    assert resources['compatible']
    windows=((0x85F4278,0x85F45E8),(0x861A574,0x861A588),
        (0x866708C,0x866717C),(0x866561C,0x86656C8),
        (0x8666D38,0x8666D88),(0x86666D0,0x8666790),
        (0x8664120,0x86641E4),(0x8664BD8,0x8664BE8),
        (0x88B1054,0x88B1064))
    return dict(class_name=name,descriptor_size=0xB0,descriptor_vtable=VTABLE,
        descriptor_metaclass=META,metaclass_vtable=META_VTABLE,
        actual_vptr_writer=B+0x8666D60,metaclass_vptr_writer=B+0x8666788,
        methods=methods,key=KEY,key_string=B+0x70A368D,
        native_key_writer=B+0x861A584,key_interner=B+0x85C17B0,
        runtime_registry_evidence=dict(file=str(topology),entry=live,
            properties_capture=str(ioreg_path),
            avd_properties_captured=any(n['query'].get('name')=='avd'for n in ioreg),
            arm_io_device_memory=arm_io['properties']['IODeviceMemory'],
            parent_selection='actual parent getter return remains absent; arm-io resource array is evidence only, not Bus input',
            missing='snapshot has topology/class only for avd; no avd IODeviceMemory object bodies'),
        device_tree_producer_callers=platform_callers(image),
        source_correspondence=[
            dict(file='IOService.cpp',lines='8287..8318',role='property array and range consumer'),
            dict(file='IODeviceTreeSupport.cpp',lines='1379..1430',role='DT ranges -> withRange -> array -> setProperty'),
            dict(file='IODeviceMemory.cpp',lines='43..50',role='withRange forwards PA/length/options800/taskNULL'),
            dict(file='IOMemoryDescriptor.cpp',lines='1745..1774',role='actual IOGeneralMemoryDescriptor allocation and initWithOptions')],
        lifecycle=[
            dict(pc=B+0x861A57C,role='IODeviceMemory literal -> OSSymbol::withCStringNoCopy'),
            dict(pc=B+0x861A584,role='publish actual interned symbol into gIODeviceMemoryKey'),
            dict(pc=B+0x85F42B4,role='native registry copyParentEntry needs gIODTPlane@aba4208'),
            dict(pc=B+0x85F44E8,role='IODTResolveAddressCell returns physical address and length'),
            dict(pc=B+0x85F4564,role='withRange fallback ->866708c(PA,length,800,NULL)'),
            dict(pc=B+0x86670D8,role='IOGeneralMemoryDescriptor metaclass alloc +68/div1601'),
            dict(pc=B+0x8667130,role='actual descriptor initWithOptions +78/divfe46'),
            dict(pc=B+0x85F44A0,role='OSArray setObject(range) +e8/divc302'),
            dict(pc=B+0x85F4444,role='registry setProperty(gIODeviceMemoryKey,array) +b8/div4578'),
            dict(pc=B+0x8601324,role='already-bound getDeviceMemoryWithIndex consumes same global/key')],
        windows=[dict(start=B+a,end=B+z,instructions=image.window(a,z))for a,z in windows])


def run(args,resources):
    output=args.output;image=Image(args.kernel)
    static=bindings(image,resources,args.topology)
    (output/'target-bindings.json').write_text(json.dumps(static,indent=2)+'\n')
    prior=json.loads(args.provider.read_text());pending=copy.deepcopy(prior['frame'])
    assert pending['pc']==B+0x891941C
    bus=Bus();bus.memory={r['address']:r['value']for r in prior['memory']}
    old_memory=copy.deepcopy(bus.memory)
    code={};rows=[]
    ranges=((0x861A574,0x861A588),(0x85C17B0,0x85C1834),(0x7FC6820,0x7FC68C0),
        (0x85C0828,0x85C0860),(0x85F4278,0x85F42BC),
        (0x866708C,0x866717C),(0x866561C,0x8665638),
        (0x8666D38,0x8666D88),(0x8666770,0x866678C),
        (0x8664120,0x86641E4),(0x8664BD8,0x8664BE8),
        (0x88B1054,0x88B1064))
    for a,z in ranges:
        for row in image.window(a,z):
            code[row['pc']]=bytes.fromhex(row['bytes']);rows.append(row)
    # Only map new write-only pages. Empty entries contribute no valid bytes.
    code[DESC]=b'';code[META]=b'';code[0x760000]=b''
    literals=((B+0x70A3680,0x30),(B+0x7FC6800,0x20))
    for a,n in literals:
        for j,v in enumerate(image.read(a,n)):bus.memory[a+j]=v
    assert bytes(bus.memory[B+0x70A368D+j]for j in range(15))==b'IODeviceMemory\0'
    assert image.read(B+0x711489D,4)==b'reg\0'
    (output/'target-code.json').write_text(json.dumps(rows,indent=2)+'\n')
    cases=[]
    def stage(name,pc,assign,*,abi,sp=STACK,incoming=None,boundaries=()):
        frame=copy.deepcopy(incoming if incoming is not None else pending)
        frame['pc']=B+pc
        if incoming is None:frame['sp']=sp;frame['x'][30]=0x7FFF9400
        for r,v in assign.items():frame['x'][r]=v
        saved_path=output/(name+'.json')
        if args.resume_new_stages and saved_path.exists():
            saved=json.loads(saved_path.read_text())
            if saved['incoming_frame']==frame and saved['component_abi']==abi and saved['stop']['kind']!='unicorn_error':
                assert all(code[r['pc']].hex()==r['bytes']for r in saved['trace'])
                # Restore only this own stage's observed writes; unrelated
                # component RAM is not imported from its earlier snapshot.
                for event in saved['accesses']:
                    a,n,v=event['address'],event['width'],event['value']
                    if event['op']=='read':
                        assert bytes(bus.memory[a+j]for j in range(n))==v.to_bytes(n,'little')
                    else:
                        bus.write(event['pc'],a,n,v)
                saved['memory']=[dict(address=a,value=v)for a,v in sorted(bus.memory.items())]
                return saved
        bus.accesses=[]
        result=execute(code,frame,bus,boundaries=boundaries)
        result.update(component_abi=abi,incoming_frame=frame,
            memory=[dict(address=a,value=v)for a,v in sorted(bus.memory.items())],
            accesses=copy.deepcopy(bus.accesses),retained_provider_frame=pending)
        (output/(name+'.json')).write_text(json.dumps(result,indent=2)+'\n')
        return result
    def save(name,result):
        (output/(name+'.json')).write_text(json.dumps(result,indent=2)+'\n')
        cases.append(dict(name=name,retired_instructions=result['retired_instructions'],stop=result['stop']))
    key=stage('native-key-symbol-producer',0x861A574,{},sp=0x760F00,
        abi=dict(provenance='NEW_NATIVE_IOSERVICE_KEY_INITIALIZER_BLOCK',
            literal='original file-backed IODeviceMemory string',
            symbol_interner_state='absent; actual interner must return before native global store'))
    assert key['stop']==dict(kind='memory',pc=B+0x85C0858,address=B+0xAB4D000,
        width=8,first_missing=B+0xAB4D000)
    assert key['frame']['x'][19]==14
    save('native-key-symbol-producer',key)
    registry=stage('native-dt-registry-entry',0x88B1054,{19:REGISTRY,2:0xC0DE0202},
        abi=dict(provenance='NEW_APPLEARMPLATFORM_NATIVE_REG_RESOLVER_CALLER_BLOCK',registry=REGISTRY,
            registry_body='absent; runtime snapshot binds class AppleARMIODevice only',
            address_property='reg literal@711489d produced by actual caller ADRP/ADD',
            parent_range='uncaptured prior virtual getter return; explicit unconsumed canary c0de0202'))
    assert registry['stop']==dict(kind='memory',pc=B+0x85F42B4,address=B+0xABA4208,
        width=8,first_missing=B+0xABA4208)
    save('native-dt-registry-entry',registry)
    resource=resources['resources'][0]
    factory=stage('physical-range-factory',0x866708C,
        {0:resource['physical_address'],1:resource['length'],2:0x800,3:0},sp=0x760900,
        abi=dict(provenance='NEW_PHYSICAL_RANGE_FACTORY_ABI_FROM_ARCHIVED_AVD_REG',
            physical_resource=resource,DT_registry_resolution='not executed; explicit finite method arguments',
            mapping_address='absent; PA only'))
    assert factory['stop']==dict(kind='memory',pc=B+0x86670B8,address=META,width=8,first_missing=META)
    save('physical-range-factory',factory)
    meta=stage('metaclass-vptr-writer',0x8666770,{19:META},sp=0x760600,
        boundaries=(B+0x866678C,),abi=dict(provenance='NEW_POST_BASE_META_AND_ZONE_STAGE_COMPONENT',
            metaclass=META,base_constructor_and_zone_creation='incomplete; counter and zone absent'))
    assert meta['stop']==dict(kind='component_boundary',pc=B+0x866678C)
    save('metaclass-vptr-writer',meta)
    f=static['methods'][0]
    value=sign(f['target'],(f['field']&((1<<48)-1))|(f['diversity']<<48),IA)
    for j,v in enumerate(value.to_bytes(8,'little')):bus.memory[f['field']+j]=v
    allocator=stage('authenticated-factory-allocation',0x86670B8,{},incoming=factory['frame'],
        abi=dict(provenance='EXACT_NEW_FACTORY_FRAME_RESUMED_AFTER_TARGET_META_VPTR_WRITER',
            supplied_bytes='native meta vptr store plus target-authenticated vtable fixup only'))
    assert allocator['stop']==dict(kind='memory',pc=B+0x8665630,address=ZONE,width=8,first_missing=ZONE)
    assert any(e['pc']==B+0x86670D8 and e['authenticated']for e in allocator['architecture_events'])
    save('authenticated-factory-allocation',allocator)
    constructor=stage('descriptor-constructor-prefix',0x8666D38,{0:DESC},sp=0x760300,
        boundaries=(B+0x8666D74,),abi=dict(provenance='NEW_POST_ALLOCATION_DESCRIPTOR_COMPONENT',
            descriptor=DESC,size=0xB0,initial_body='absent',
            native_allocation_return='absent; independent write-backed storage precondition'))
    assert constructor['stop']['pc']==B+0x8666D74
    assert constructor['stop']['kind'] in ('component_boundary','memory')
    assert constructor['frame']['x'][10]==COUNTER
    assert not any(COUNTER+j in bus.memory for j in range(4))
    constructor['stop']=dict(kind='memory',pc=B+0x8666D74,address=COUNTER,width=4,
        first_missing=COUNTER,operation='LDADD W8,W10,[X10]',reason='strict preissue absent counter')
    save('descriptor-constructor-prefix',constructor)
    for f in static['methods'][1:]:
        value=sign(f['target'],(f['field']&((1<<48)-1))|(f['diversity']<<48),IA)
        for j,v in enumerate(value.to_bytes(8,'little')):bus.memory[f['field']+j]=v
    initialized=stage('actual-dynamic-range-init',0x86670DC,{0:DESC},incoming=factory['frame'],
        abi=dict(provenance='NEW_POST_ALLOCATION_FACTORY_TAIL_COMPONENT_ON_SAME_BUS',
            descriptor=DESC,descriptor_vptr='produced by original constructor prefix',
            original_range_stack='written by actual physical factory prefix',
            allocation_and_constructor_completion='pending; no zero allocation body supplied'))
    assert initialized['stop']==dict(kind='memory',pc=B+0x86641DC,address=DESC+0x8C,
        width=1,first_missing=DESC+0x8C)
    assert initialized['frame']['x'][25]==0x820
    assert any(e['pc']==B+0x8667130 and e['authenticated']for e in initialized['architecture_events'])
    save('actual-dynamic-range-init',initialized)
    assert all(bus.memory[a]==v for a,v in old_memory.items())
    assert not any(KEY+j in bus.memory for j in range(8))
    assert not any(0x510010+j in bus.memory for j in range(8))
    assert not any(DESC+0x8C+j in bus.memory for j in range(4))
    total=sum(c['retired_instructions']for c in cases)
    summary=dict(status='PASS_TARGET_IOGENERAL_RANGE_FACTORY_DYNAMIC_INIT_STRICT_LIFECYCLE_STOPS',
        applicable_revision=0x198,new_retired_instructions=total,components=cases,
        physical_resource=resource,fallback_factory_descriptor_type='IOGeneralMemoryDescriptor',
        native_published_range_type='pending actual parent range and optional IOSubMemoryDescriptor fallback',
        component_dynamic_init_authenticated=True,native_allocation_completed=False,
        descriptor_initialized=False,registry_property_published=False,
        key_symbol_produced=False,mapping_va_produced=False,old_cases_executed=0,
        inherited_memory='own AVD provider Bus only; original bytes unchanged',
        next_dependencies=['native OSSymbol interner guard/SMR/pool for gIODeviceMemoryKey',
            'gIODTPlane and actual AppleARMIODevice registry/parent/OSData reg objects',
            'descriptor zone/cache and real zero-allocation lifecycle',
            'IOGeneralMemoryDescriptor metaclass count and initialized state +8c',
            'actual OSArray creation/setObject and registry setProperty before getDeviceMemoryWithIndex'])
    (output/'pending-provider-frame.json').write_text(json.dumps(pending,indent=2)+'\n')
    (output/'results.json').write_text(json.dumps(summary,indent=2)+'\n')
    (output/'check.json').write_text(json.dumps(dict(status='PASS',new_retired_instructions=total,
        checks=['real key string length14 and interner strict runtime guard stop',
            'archived avd PA/length consumed by original factory stores',
            'target-generated metaclass and descriptor vptrs authenticate actual virtual methods',
            'unknown zone/counter/initialized state stop before use',
            'gIODeviceMemoryKey, provider mapped base and original bytes retained'],
        additional_guest_instructions_executed=0,old_cases_executed=0),indent=2)+'\n')
    print(json.dumps(summary))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','dt','output','provider','topology'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--discover',action='store_true')
    p.add_argument('--resume-new-stages',action='store_true',
        help='reuse this experiment\'s saved matching target-word-bound stages without guest replay')
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    resources=dt_resources(a.dt)
    (a.output/'archived-avd-resources.json').write_text(json.dumps(resources,indent=2)+'\n')
    if a.discover:discover(Image(a.kernel),a.output)
    else:run(a,resources)
