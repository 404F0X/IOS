"""Execute the h16 reset MMU producer with explicit physical boot inputs.

This independent cold machine never imports the pending config/factory RAM.
CPU register and loader/MMIO values remain named inputs, not device captures.
"""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import inspect
import json
import subprocess
from pathlib import Path
import resource_pool as pool
from capstone import Cs, CS_ARCH_ARM64
from mmu_community_registers import CommunityMMURegisters

UUID = ['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
WINDOWS = ((0x228, 0x268), (0x278, 0x690), (0x6B8, 0x7A4))
SYSOPS = ('mrs', 'msr', 'ic', 'tlbi', 'dsb', 'isb')
MASK = (1 << 64) - 1
TABLE_BEGIN, TABLE_SIZE = 0xF0000, 0x8000


def build(args, code_base):
    """Decode unchanged relative words at their declared execution addresses."""
    source = inspect.getsource(pool.build_map)
    extra = '''elif instruction.mnemonic in SYSOPS:
                word=int.from_bytes(instruction.bytes,'little')
                if instruction.mnemonic=='mrs':
                    register=int(op.split(',')[0].strip()[1:])
                    body=f'c=archop(s,{word}U,0,0);if(!s->error)s->x[{register}]=c;break;'
                else:
                    operand=op.rsplit(',',1)[-1].strip()
                    value='s->x['+operand[1:]+']' if operand.startswith('x') and operand[1:].isdigit() else '0'
                    body=f'archop(s,{word}U,{value},0);break;'
            elif instruction.mnemonic == 'bfc':
                destination,lsb,width=(v.strip() for v in op.split(','))
                register=int(destination[1:])
                bits=64 if destination.startswith('x') else 32
                mask=((1<<bits)-1)^(((1<<int(width[1:],0))-1)<<int(lsb[1:],0))
                body=f's->x[{register}]&={mask}ULL;break;'
            elif instruction.mnemonic == 'ror' and '#' in op:
                destination,origin,amount=(v.strip() for v in op.split(','))
                bits=64 if destination.startswith('x') else 32
                shift=int(amount[1:],0)%bits
                mask=(1<<bits)-1
                read=f'(s->x[{int(origin[1:])}]&{mask}ULL)'
                expression=read if not shift else f'(({read}>>{shift})|({read}<<{bits-shift}))'
                body=f's->x[{int(destination[1:])}]={expression}&{mask}ULL;break;'
            elif instruction.mnemonic == 'prfm':'''
    marker = '    bound={int(w[0],16)'
    assert marker in source
    source = source.replace(marker, "    source=source.replace(\"elif instruction.mnemonic == 'prfm':\"," + repr(extra) + ")\n" + marker)
    # The inserted emitter is compiled in the existing builder's namespace.
    source = source.replace('namespace=dict(builder.__dict__,read_va=read_code,WINDOWS=windows)',
                            'namespace=dict(builder.__dict__,read_va=read_code,WINDOWS=windows,SYSOPS=SYSOPS)')
    namespace = dict(pool.__dict__, SYSOPS=SYSOPS)
    namespace['read_va'] = lambda raw, segments, a, n: pool.read_va(raw, segments, a-code_base, n)
    exec(compile(source, __file__ + ':pure-build', 'exec'), namespace)
    directory = args.output / ('map-' + hex(code_base)[2:])
    windows = tuple((lo+code_base, hi+code_base) for lo, hi in WINDOWS)
    binding = namespace['build_map'](args.payload, args.artifact_root, args.base_map, directory, windows)
    map_c = directory / 'map.c'
    text = map_c.read_text()
    marker = 'U a,b,c;switch(s->pc)'
    assert marker in text
    # The actual translation tables must also permit every instruction fetch.
    # This uses the existing memory ABI and leaves architectural events alone.
    text = text.replace(marker, 'U fetched=load(s,s->pc,4);(void)fetched;' + marker, 1)
    map_c.write_text(text)
    subprocess.run(['cc', '-shared', '-fPIC', '-O0', '-o', str(directory/'map.so'), str(map_c)], check=True)
    return binding, directory


class Architecture:
    def __init__(self, words):
        self.sites = {int(a,16): (int.from_bytes(bytes.fromhex(w),'little'), m, op)
                      for a,w,m,op in words if m in SYSOPS}
        self.values, self.events, self.inputs, self.format_sites = {}, [], {}, {}

    def state(self):
        return copy.deepcopy(dict(values=self.values, events=self.events, inputs=self.inputs))

    def restore(self, saved):
        self.values, self.events, self.inputs = copy.deepcopy((saved['values'], saved['events'], saved['inputs']))

    def operation(self, pc, word, a, b):
        expected, mnemonic, op = self.sites[pc]
        assert expected == word
        if mnemonic == 'mrs':
            name = op.split(',')[1].strip()
            if name in self.values: value = self.values[name]
            elif name in self.inputs: value = self.inputs[name]
            else: raise KeyError(('native CPU register input missing', name, hex(pc)))
        elif mnemonic == 'msr':
            name, operand = (x.strip() for x in op.split(','))
            value = int(operand[1:], 0) if operand.startswith('#') else a
            self.values[name] = value
        else:
            value = 0
        self.events.append(dict(pc=hex(pc), word=hex(word), mnemonic=mnemonic, operands=op, value=hex(value)))
        return value


class BootMemory(pool.WorkerMemory):
    """Physical RAM plus walks through target-produced, same-machine tables."""
    def __init__(self, raw, code_base, data_delta, arch):
        super().__init__(raw)
        self.code_base, self.data_delta, self.arch = code_base, data_delta, arch
        self.storage_admissions = []
        self.mmio_input, self.mmio_writes, self.fetches, self.walk_count = None, [], 0, 0
        self.initialized_data = ((data_delta+0xECA70, data_delta+0xECA80),)

    def physical(self, address, width):
        result = bytearray()
        text = next(s for s in self.segments if s['name']=='__TEXT')
        for p in range(address, address+width):
            if p in self.bytes: result.append(self.bytes[p]); continue
            va = p-self.code_base
            if 0 <= va < text['filesize']:
                result.append(self.payload[text['fileoff']+va]); continue
            if any(lo <= p < hi for lo,hi in self.initialized_data):
                result.extend(pool.read_va(self.payload,self.segments,p-self.data_delta,1)); continue
            raise KeyError(('missing physical backing',hex(p)))
        return bytes(result)

    def translate(self, address, kind):
        if not self.arch.values.get('sctlr_el1',self.arch.inputs.get('sctlr_el1',0)) & 1:
            return address
        tcr, root = self.arch.values['tcr_el1'], self.arch.values['ttbr0_el1']
        if (tcr&63) != 24 or (tcr>>14&3) != 2 or address >= 1<<40:
            raise KeyError(('unsupported translation geometry/address',hex(address),hex(tcr)))
        base, entries = root, 16
        for shift in (36,25,14):
            index = address>>shift & (entries-1)
            pte = int.from_bytes(self.physical(base+index*8,8),'little')
            if pte&3 != 3: raise KeyError(('invalid target descriptor',hex(address),shift,hex(pte)))
            base, entries = pte & (((1<<42)-1) & ~0x3fff), 2048
        if kind=='w' and pte&0x80: raise KeyError(('write to read-only page',hex(address)))
        if kind=='x' and pte & (1<<53): raise KeyError(('execute-never page',hex(address)))
        self.walk_count += 1
        return base | (address&0x3fff)

    def fetch(self, address):
        physical = self.translate(address,'x')
        data = self.physical(physical,4)
        assert self.code[address] == data, ('instruction backing differs',hex(address),data.hex())
        self.fetches += 1
        self.accesses.append(('r',self.pc,address,4,data.hex()))
        return data

    def read(self, address, width):
        self.failed_beat = (address,width)
        try:
            if address==self.pc and width==4 and address in self.code:
                return self.fetch(address)
            if address==0x50188003C and width==4:
                if self.mmio_input is None: raise KeyError(('native warm-boot MMIO input missing',hex(address)))
                data = self.mmio_input.to_bytes(4,'little')
            else:
                data = b''.join(self.physical(self.translate(a,'r'),1) for a in range(address,address+width))
            self.accesses.append(('r',self.pc,address,width,data.hex()))
            return data
        except KeyError:
            self.accesses.append(('fault',self.pc,address,width))
            raise

    def write(self, address, data):
        self.failed_beat = (address,len(data))
        if address==0x501340008 and len(data)==8:
            self.mmio_writes.append(dict(pc=hex(self.pc),address=hex(address),data=data.hex()))
        else:
            destinations=[self.translate(a,'w') for a in range(address,address+len(data))]
            if any(a not in self.bytes for a in destinations): raise KeyError(('missing writable physical backing',hex(address)))
            self.bytes.update(zip(destinations,data))
        self.accesses.append(('w',self.pc,address,len(data),data.hex()))


def original(bus, arch, initial, ram, final, expected, accesses, architecture, output, strict_error):
    """Reuse the original-word oracle; CPU ops use the declared input interface."""
    source = inspect.getsource(pool.original_check)
    source = source.replace('    for pc, word in bus.code.items():',
                            '    for address,width in written_ranges:admit(address,width)\n    for pc, word in bus.code.items():')
    source = source.replace('        if pc == final_pc:',
                            '        if pc == final_pc:\n            final_fetch(pc)')
    marker = '        executed.append(pc)'
    hook = '''        bus.pc=pc
        bus.fetch(pc)
        if pc in arch.sites:
            word,mnemonic,operands=arch.sites[pc]
            operand=operands.rsplit(',',1)[-1].strip()
            value=machine.reg_read(getattr(A,'UC_ARM64_REG_X'+operand[1:])) if mnemonic=='msr' and operand.startswith('x') else 0
            banked=getattr(arch,'banked_sp',False) and mnemonic=='msr' and operands.startswith('spsel,')
            if banked:value=machine.reg_read(A.UC_ARM64_REG_SP)
            value=arch.operation(pc,word,value,0)
            if banked:machine.reg_write(A.UC_ARM64_REG_SP,value)
            if mnemonic=='mrs':
                machine.reg_write(getattr(A,'UC_ARM64_REG_X'+operands.split(',')[0].strip()[1:]),value)
            machine.reg_write(A.UC_ARM64_REG_PC,pc+4)
            return
'''
    source = source.replace(marker,marker+'\n'+hook)
    source = source.replace('    return dict(instructions=len(executed),',
                            '    save_execution(executed)\n    return dict(instructions=len(executed),')
    def final_fetch(pc):
        if strict_error:
            bus.pc=pc
            try: bus.read(pc,4)
            except KeyError: pass
    # Mapping a UC virtual page only supplies emulator storage. Every actual
    # write still passes BootMemory.write and its independent physical walk;
    # no content/result is populated from the recorded target writes.
    namespace = dict(pool.original_check.__globals__, save_execution=lambda pcs:pool.write(output,pcs),final_fetch=final_fetch,
                     written_ranges=[(r[2],r[3]) for r in accesses if r[0]=='w'])
    exec(compile(source,__file__+':original-words','exec'),namespace)
    target_arch, target_mmio = arch.state(), list(bus.mmio_writes)
    target_fetches, target_walks = bus.fetches, bus.walk_count
    arch.restore(architecture)
    bus.mmio_writes, bus.fetches, bus.walk_count = [], 0, 0
    operation, observed = arch.operation, []
    def record_operation(*args):
        first=len(arch.events)
        value=operation(*args)
        observed.extend(copy.deepcopy(arch.events[first:]))
        return value
    arch.operation=record_operation
    try:
        result=namespace['original_check'](bus,arch,initial,ram,final,expected,accesses)
        # The reused oracle removes only its appended event suffix on exit.
        assert arch.values==target_arch['values']
        assert observed==target_arch['events'][len(architecture['events']):]
        assert bus.mmio_writes==target_mmio[len(architecture['mmio_writes']):]
        assert bus.fetches==target_fetches-architecture['fetches']
        # A failing STP may be two8B C beats versus one16B UC callback.
        # Walk-attempt counts are diagnostics; the failed instruction is
        # unretired, while architectural state and committed bytes are checked.
        if strict_error!=1:assert bus.walk_count==target_walks-architecture['walk_count']
        result['translation_attempts']=dict(target=target_walks-architecture['walk_count'],oracle=bus.walk_count)
    finally:
        arch.operation=operation
        arch.restore(target_arch)
        bus.mmio_writes, bus.fetches, bus.walk_count = target_mmio, target_fetches, target_walks
    result['architecture']='declared CPU inputs and target system-register writes; actual target table walks for ordinary/fetch memory'
    return result


class Bootstrap:
    def __init__(self,args,binding,map_directory,name,code_base,data_delta):
        self.args,self.out=args,args.output/name
        self.out.mkdir(parents=True,exist_ok=True)
        self.code,self.words,self.raw,self.image=binding
        self.arch=Architecture(self.words)
        self.bus=BootMemory(self.raw,code_base,data_delta,self.arch)
        self.bus.code=self.code
        self.abi=pool.load_abi(args.artifact_root)
        self.frame=self.abi.Frame()
        self.frame.x[:]=[0xABC000+j for j in range(31)]
        C.memset(C.addressof(self.frame.q),0xA5,C.sizeof(self.frame.q))
        self.frame.pc,self.frame.sp,self.frame.x[0]=code_base+0x228,0,0x30000000
        self.engine=self.abi.Native(self.bus,self.arch,self.frame,map_directory/'map.so')
        self.rows,self.inputs=[],[]
        self.map_directory=map_directory
        # Raw storage is initialized by actual450..458, not by the host.
        self.bus.put(data_delta+TABLE_BEGIN,b'\xCC'*TABLE_SIZE)
        if data_delta!=code_base:
            self.bus.put(code_base+0x423C,(data_delta+0xD4000).to_bytes(8,'little'))
        self.inputs.append(dict(role='EXPLICIT_COLD_LOADER_LAYOUT',code_execution_base=hex(code_base),
            data_delta=hex(data_delta),data_physical_base=hex(data_delta+0xD4000),
            loader_patch_used=data_delta!=code_base,boot_argument_token='30000000, unconsumed',
            source='parameterized software boot input; not captured physical device layout',
            file_data_ranges=[[hex(a),hex(b)] for a,b in self.bus.initialized_data]))

    def stage(self,name,end):
        before,ram=pool.frame_json(self.frame),dict(self.bus.bytes)
        before_arch=self.arch.state()
        before_arch.update(mmio_writes=list(self.bus.mmio_writes),fetches=self.bus.fetches,walk_count=self.bus.walk_count)
        checked=self.out/(name+'.json.gz')
        target=self.out/(name+'-target.json.gz')
        if checked.exists():
            saved=pool.read(checked)
            assert saved['initial_frame']==before and saved['initial_ram']==pool.pack_overlay({},ram)
        elif target.exists(): saved=pool.read(target)
        else:
            self.bus.accesses=[]
            self.frame.error=self.frame.detail=0
            result=self.engine.run(end)
            saved=dict(initial_frame=before,initial_ram=pool.pack_overlay({},ram),
                frame=pool.frame_json(self.frame),error=int(self.frame.error),detail=hex(self.frame.detail),
                ram_overlay=pool.pack_overlay({},self.bus.bytes),result=result,
                accesses=list(self.bus.accesses),architecture=self.arch.state(),
                mmio_input=self.bus.mmio_input,mmio_writes=list(self.bus.mmio_writes),fetches=self.bus.fetches,walk_count=self.bus.walk_count)
            pool.write(target,saved)
        if target.exists() or checked.exists():
            self.bus.bytes=unpack(saved['ram_overlay'])
            self.frame=pool.restore_frame(self.abi,saved['frame'],saved['error'],int(saved['detail'],16))
            self.engine.frame=self.frame
            self.arch.restore(saved['architecture'])
            self.bus.mmio_writes,self.bus.fetches,self.bus.walk_count=saved['mmio_writes'],saved['fetches'],saved['walk_count']
        if 'check' not in saved:
            check=original(self.bus,self.arch,before,ram,pool.frame_json(self.frame),dict(self.bus.bytes),
                           saved['accesses'],before_arch,self.out/(name+'-pcs.gz'),int(self.frame.error))
            check.update(name=name,pc=hex(self.frame.pc),error=int(self.frame.error),detail=hex(self.frame.detail))
            saved['check']=check
            pool.write(checked,saved)
        self.rows.append(saved['check'])
        print(name,saved['check']['instructions'],hex(self.frame.pc),int(self.frame.error),flush=True)
        return self.frame


def unpack(rows):
    return {int(r['address'],16)+j:v for r in rows for j,v in enumerate(bytes.fromhex(r['data']))}


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    """Restore this physical machine/current or strict-input epoch, zero guest."""
    current=pool.read(directory/'checkpoint.json.gz')
    saved=current if stage is None else pool.read(directory/(stage+'.json.gz'))
    code_base=int(current['check']['code_execution_base'],16)
    data_delta=int(current['check']['data_delta'],16)
    map_directory=directory.parent/('map-'+hex(code_base)[2:])
    source=pool.read(map_directory/'source.json')
    arch=Architecture(source['words'])
    arch.restore(saved['architecture'])
    bus=BootMemory(payload.read_bytes(),code_base,data_delta,arch)
    bus.code={int(a,16):bytes.fromhex(w) for a,w,_,_ in source['words']}
    bus.bytes=unpack(saved['ram_overlay'])
    bus.mmio_input=saved['mmio_input']
    bus.mmio_writes,bus.fetches,bus.walk_count=saved['mmio_writes'],saved['fetches'],saved['walk_count']
    abi=pool.load_abi(artifact_root)
    frame=pool.restore_frame(abi,saved['frame'],saved['error'],int(saved['detail'],16))
    return saved,bus,arch,frame,abi.Native(bus,arch,frame,map_directory/'map.so')


def run_case(args,binding,map_directory,name,code_base,data_delta,parange):
    n=Bootstrap(args,binding,map_directory,name,code_base,data_delta)
    stops=[]
    for index in range(8):
        frame=n.stage('native-input-'+str(index),code_base+0x4FC)
        if not frame.error: break
        stops.append(dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)))
        if frame.error==3:
            word,mnemonic,operands=n.arch.sites[int(frame.pc)]
            assert mnemonic=='mrs'
            register=operands.split(',')[1].strip()
            assert register not in n.arch.inputs
            values={'mpidr_el1':0,'sctlr_el1':0,'id_aa64mmfr0_el1':(1<<20)|parange}
            n.arch.inputs[register]=values[register]
            n.inputs.append(dict(role='EXPLICIT_SOFTWARE_CPU_INPUT',register=register,value=hex(values[register]),
                                 device_value=False,strict_frame='native-input-'+str(index)+'.json.gz'))
        elif (frame.error,frame.pc,frame.detail)==(1,code_base+0x2D4,0x50188003C):
            n.bus.mmio_input=0
            n.inputs.append(dict(role='EXPLICIT_SOFTWARE_COLD_BOOT_MMIO_INPUT',address='50188003c',value=0,
                                 hardware_completion=False,strict_frame='native-input-'+str(index)+'.json.gz'))
        else: raise AssertionError(('unexpected boot boundary',pool.frame_json(frame),int(frame.error),hex(frame.detail)))
    else: raise AssertionError('boot input budget')
    assert frame.pc==code_base+0x4FC and not frame.error
    n.inputs.append(dict(role='FIRST_CPU_COLD_BOOT_FUNCTION_PROFILE',cache_initially_disabled=True,
                         address_bits='file initializer40',mode='file initializer1',PARange=parange))
    initial_tables=bytes(n.bus.bytes[data_delta+TABLE_BEGIN+j] for j in range(TABLE_SIZE))
    shared=C.CDLL(str((args.output/'reference.so').resolve()))
    shared.ane_bootstrap_initial_tables.argtypes=[C.c_uint64,C.c_uint64,C.c_void_p]
    model=(C.c_uint64*4096)()
    shared.ane_bootstrap_initial_tables(code_base,data_delta,model)
    assert bytes(model)==initial_tables,'entire initial table buffer C'
    assert n.arch.values['tcr_el1']==0x40808118|(parange<<32)
    assert n.arch.values['ttbr0_el1']==data_delta+0xF7F80
    tcr_decode=args.decoder.decode_tcr(n.arch.values['tcr_el1'])
    assert tcr_decode['fields']['TG0']==2 and tcr_decode['fields']['T0SZ']==24
    assert tcr_decode['fields']['IPS']==parange and tcr_decode['fields']['EPD1']==1
    frame=n.stage('actual-MMU-enable-and-recursive-mappings',0x94920 if code_base==0 else code_base+0x94920)
    if code_base:
        assert (frame.error,frame.pc,frame.detail)==(1,code_base+0x500,code_base+0x500)
        outcome='PASS_UNMAPPED_ENABLE_FETCH_BOUNDARY'
        model_checked=False
    else:
        assert not frame.error and frame.pc==0x94920
        stack_base=int.from_bytes(pool.read_va(n.raw,n.image['segments'],0x7D0,8),'little')
        size_pointer=int.from_bytes(pool.read_va(n.raw,n.image['segments'],0x7D8,8),'little')
        stack_size=int.from_bytes(pool.read_va(n.raw,n.image['segments'],size_pointer,4),'little')
        outputs=(C.c_uint64*14)()
        shared.ane_bootstrap_reference.argtypes=[C.c_uint64,C.c_uint64,C.c_uint32,C.c_uint64,C.c_uint64,C.c_uint64,C.c_void_p,C.c_void_p]
        shared.ane_bootstrap_reference.restype=C.c_int
        assert shared.ane_bootstrap_reference(code_base,data_delta,parange,stack_base,stack_size,0x30000000,model,outputs)==0
        assert bytes(model)==bytes(n.bus.bytes[data_delta+TABLE_BEGIN+j] for j in range(TABLE_SIZE)), 'entire final tables C'
        actual=[n.arch.values['mair_el1'],n.arch.values['tcr_el1'],n.arch.values['ttbr0_el1'],
                n.arch.values['sctlr_el1'],int(frame.x[2]),int(frame.x[1]),int(frame.sp)]+list(frame.x[:7])
        assert actual==list(outputs),([hex(v) for v in actual],[hex(v) for v in outputs])
        # The original handoff PC and every mapped code/data page are reachable
        # through descriptors produced on this same physical machine.
        assert n.bus.translate(0x94920,'x')==0x94920
        for va in range(0xD4000,0x50C0D0,0x4000):
            assert n.bus.translate(va,'w')==va+data_delta
        assert n.bus.translate(int(frame.x[1]),'r')==n.arch.values['ttbr0_el1']
        assert n.bus.translate(int(frame.x[2]),'r')==data_delta+TABLE_BEGIN
        outcome,model_checked='PASS_BOOT_HANDOFF',True
    check=dict(status=outcome,new_original_instructions=sum(r['instructions'] for r in n.rows),
        stages=n.rows,inputs=n.inputs,strict_native_input_stops=stops,
        initial_entire_32KiB_table_C=True,final_entire_32KiB_and_outputs_C=model_checked,
        code_execution_base=hex(code_base),data_delta=hex(data_delta),PARange=parange,
        fetches=n.bus.fetches,translated_accesses=n.bus.walk_count,
        system_registers={k:hex(v) for k,v in n.arch.values.items()},
        native_device_inputs_supplied=False,other_Bus_RAM_imported=False,old_inputs_reexecuted=0,
        runtime_94920_entered=False)
    pool.write(n.out/'checkpoint.json.gz',dict(frame=pool.frame_json(frame),error=int(frame.error),detail=hex(frame.detail),
        ram_overlay=pool.pack_overlay({},n.bus.bytes),architecture=n.arch.state(),mmio_input=n.bus.mmio_input,
        mmio_writes=n.bus.mmio_writes,fetches=n.bus.fetches,walk_count=n.bus.walk_count,check=check))
    pool.write(n.out/'checks.json',check)
    pool.write(n.out/'community-decode.json',dict(tcr=tcr_decode,
        descriptors=[args.decoder.decode_pte(pool.value(n.bus,data_delta+a))
                     for a in (0xF7F80,0xF4000,0xF0000,0xF0000+53*8)]))
    return check


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    assert not (args.output/'checks.json').exists(),'completed input exists; read retained result'
    pool.write(args.output/'experiment.json',dict(
        hypothesis='actual reset produces TCR/TTBR and working recursive mappings before94920; target words and same-machine physical table walks suffice under declared cold CPU/loader inputs',
        expected='complete32KiB initial/final table buffer plus14 output values match independent C; all postenable fetch/data accesses walk real produced tables',
        native_inputs='MPIDR/SCTLR/MMFR0 and cold-status MMIO strict stops precede software input admission',
        excluded='old runtime mapper RAM/PAR identity ABI and pending config/factory Bus; unobserved physical layout as device state'))
    args.decoder=CommunityMMURegisters(args.artifact_root/'sources/m1n1-1c6e5d8914628250709350418546f6bdc426f8cd')
    shared=args.output/'reference.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(shared),
                    str(Path(__file__).with_suffix('.c'))],check=True)
    cases=[]
    for code_base,values in ((0,((0,2),(0x10000000,5),(0x24000000,4))),
                            (0x10000000,((0x20000000,5),))):
        binding,map_directory=build(args,code_base)
        assert binding[3]['uuid']==UUID
        pool.write(map_directory/'source.json',dict(words=binding[1],UUID=UUID,code_base=hex(code_base)))
        for data_delta,parange in values:
            name='code-'+hex(code_base)[2:]+'-data-'+hex(data_delta)[2:]+'-PARange-'+str(parange)
            cases.append(run_case(args,binding,map_directory,name,code_base,data_delta,parange))
    check=dict(status='PASS',new_original_instructions=sum(c['new_original_instructions'] for c in cases),
               cases=cases,old_inputs_reexecuted=0,native_config_resumed=False)
    pool.write(args.output/'checks.json',check)
    print(json.dumps({k:v for k,v in check.items() if k!='cases'},indent=2))


def discover(args):
    from capstone import Cs, CS_ARCH_ARM64
    raw = args.payload.read_bytes()
    image = pool.macho(raw)
    assert image['uuid'] == UUID
    md = Cs(CS_ARCH_ARM64, 0)
    words = [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
             for lo, hi in WINDOWS
             for i in md.disasm(pool.read_va(raw, image['segments'], lo, hi-lo), lo)]
    literals = {hex(a): pool.read_va(raw, image['segments'], a, n).hex()
                for a, n in ((0x690, 40), (0x7A8, 0x90), (0x423C, 8),
                             (0xECA70, 16), (0xECDC8, 8))}
    args.output.mkdir(parents=True, exist_ok=True)
    pool.write(args.output / 'discovery.json', dict(UUID=image['uuid'],
               segments=image['segments'], words=words, literals=literals))
    for a, word, mnemonic, op in words:
        if 0x4B0 <= int(a, 16): print(a, mnemonic, op)
    print(json.dumps(literals, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name, default in [('payload', '../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
                          ('artifact-root', '../recovered-artifacts'),
                          ('base-map', '../../ane-target-task/dma-map'),
                          ('output', '../../ane-mmu-bootstrap')]:
        parser.add_argument('--' + name, type=Path, default=Path(default))
    parser.add_argument('--discover', action='store_true')
    args = parser.parse_args()
    if args.discover: discover(args)
    else: run(args)
