"""New finite GPIO leaf ABIs: save original-word targets, then compare C."""
from __future__ import annotations
import argparse,copy,ctypes as C,json,subprocess,uuid
from pathlib import Path
import struct
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn.arm64_const import *
from mmu_runtime_callbacks_check import image,load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Bus,Action,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_timer_check import pack,unpack,frame,REGS

OBJECT=0x20006ba6f8
DEVICE=0x501880020
STACK,SP,RETURN=0x700000,0x700f00,0x900000
GET,SET=0x88d8,0x8938
MASK=(1<<64)-1


class Result(C.Structure):
    _fields_=[(n,U)for n in 'value stop missing width reads writes'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]


class Missing(Exception):
    def __init__(self,kind,pc,address,width):
        self.detail=[kind,pc,address,width]
        super().__init__(self.detail)


class LeafBus:
    def __init__(self,ram,port):
        self.memory=unpack(ram);self.port=copy.deepcopy(port);self.accesses=[];self.strict=[]

    def _missing(self,kind,pc,address,width):
        error=Missing(kind,pc,address,width);self.strict.append(error.detail);raise error

    def read(self,pc,address,width):
        if DEVICE&~0xfff<=address<(DEVICE&~0xfff)+0x1000:
            port=self.port;position=port['read_position']
            if position==len(port['read_observations']):self._missing('read',pc,address,width)
            row=port['read_observations'][position]
            if(row['pc'],row['address'],row['width'])!=(pc,address,width):self._missing('read',pc,address,width)
            data=row['value'].to_bytes(width,'little');port['read_position']+=1
            port['transactions'].append(['r',pc,address,width,data.hex()])
        else:
            if any(address+j not in self.memory for j in range(width)):self._missing('read',pc,address,width)
            data=bytes(self.memory[address+j]for j in range(width))
        self.accesses.append(['r',pc,address,width,data.hex()]);return data

    def write(self,pc,address,data):
        width=len(data)
        if DEVICE&~0xfff<=address<(DEVICE&~0xfff)+0x1000:
            port=self.port;position=port['write_position']
            if position==len(port['write_admissions']):self._missing('write',pc,address,width)
            row=port['write_admissions'][position]
            if(row['pc'],row['address'],row['width'])!=(pc,address,width):self._missing('write',pc,address,width)
            port['write_position']+=1;port['transactions'].append(['w',pc,address,width,data.hex()])
        else:
            if any(address+j not in self.memory for j in range(width)):self._missing('write',pc,address,width)
            self.memory.update(enumerate(data,address))
        self.accesses.append(['w',pc,address,width,data.hex()])


def definitions():
    return [dict(name=name,entry=entry,count=count,index=index,value=value,**extra)for name,entry,count,index,value,extra in [
        ('get-first-zero',GET,8,0,0,dict(sample=0)),
        ('get-last-ones',GET,8,7,0,dict(sample=0xffffffff)),
        ('set-first-zero',SET,8,0,0,{}),
        ('set-last-W2-truncation',SET,8,7,0x100000001,{}),
        ('set-u32-sign',SET,8,3,0x80000000,{}),
        ('set-u32-ones',SET,8,7,0xffffffff,{}),
        ('get-dynamic-count3',GET,3,2,0,dict(sample=0x13579bdf)),
        ('set-dynamic-count3',SET,3,2,0x89abcdef,{}),
        ('get-singleton-sign',GET,1,0,0,dict(sample=0x80000000)),
        ('get-index-equals-count',GET,8,8,0,{}),
        ('set-index-equals-count',SET,8,8,0xdeadbeef,{}),
        ('get-empty-count',GET,0,0,0,{}),
        ('set-dynamic-invalid',SET,3,3,7,{}),
        ('get-unsigned64-index',GET,8,MASK,0,{}),
        ('get-missing-device',GET,8,2,0,dict(missing_device=True)),
        ('set-missing-write-sink',SET,8,2,0x2468ace0,dict(missing_device=True)),
        ('get-missing-count',GET,8,0,0,dict(missing_count=True)),
        ('set-missing-base',SET,8,0,0x1234,dict(missing_base=True)),
    ]]


def finite_input(case):
    memory={STACK+j:0xcc for j in range(0x1000)}
    for offset,key,value in [(0x40,'missing_count',case['count']),(0x48,'missing_base',DEVICE)]:
        if not case.get(key):memory.update(enumerate(value.to_bytes(8,'little'),OBJECT+offset))
    port=dict(read_observations=[],write_admissions=[],read_position=0,write_position=0,transactions=[],
        backing='none; explicit observations and write-only sinks',native_observation=False)
    if case['index']<case['count']and not case.get('missing_device'):
        address=(DEVICE+(case['index']<<2))&MASK
        if case['entry']==GET:
            port['read_observations'].append(dict(pc=0x88f4,address=address,width=4,value=case.get('sample',0),
                origin='independent finite software function input, not a device observation or prior write'))
        else:port['write_admissions'].append(dict(pc=0x8954,address=address,width=4,
            origin='explicit write-only sink; its value is produced by original STR W2'))
    return dict(case=case,object=OBJECT,base_scalar_origin='confirmed GPIO constructor produced+48=501880020; no constructor RAM imported',
        count_origin='confirmed8 or explicitly changed finite0/1/3 field ABI',ram=pack(memory),port=port,
        stack='new private software function stack filledCC',return_pc=RETURN)


def original(code,data):
    case=data['case'];bus=LeafBus(data['ram'],data['port']);uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    pages={0x8000,STACK,RETURN,OBJECT&~0xfff,DEVICE&~0xfff}
    for page in pages:uc.mem_map(page,0x1000)
    for pc,word in code.items():uc.mem_write(pc,word)
    for row in data['ram']:uc.mem_write(int(row['address'],0),bytes.fromhex(row['data']))
    for i,reg in enumerate(REGS):uc.reg_write(reg,0x1110000000000000+i)
    for i,value in enumerate([OBJECT,case['index'],case['value']]):uc.reg_write(REGS[i],value)
    for i in range(32):uc.reg_write(globals()['UC_ARM64_REG_Q'+str(i)],int.from_bytes(bytes([i+1])*16,'little'))
    uc.reg_write(UC_ARM64_REG_SP,SP);uc.reg_write(REGS[29],SP);uc.reg_write(REGS[30],RETURN)
    uc.reg_write(UC_ARM64_REG_PC,case['entry']);uc.reg_write(UC_ARM64_REG_NZCV,0)

    def memory_hook(machine,access,address,width,value,_):
        pc=machine.reg_read(UC_ARM64_REG_PC)
        if access==UC_MEM_READ:
            content=bus.read(pc,address,width)
            # This temporary Unicorn mapping carries no Device state. The
            # explicit port must approve every read before these bytes exist.
            machine.mem_write(address,content)
        else:bus.write(pc,address,(value&((1<<(8*width))-1)).to_bytes(width,'little'))
    uc.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory_hook)
    initial=frame(uc);trace=[];status=missing=width=0;fault_before=fault_after=None
    for _ in range(64):
        pc=uc.reg_read(UC_ARM64_REG_PC)
        if pc==RETURN:break
        if pc in (0x892c,0x898c):status=4;missing=0x291a4;break
        if pc not in code:status=4;missing=pc;break
        before=frame(uc)
        try:uc.emu_start(pc,RETURN,count=1)
        except Missing as error:
            kind,_,missing,width=error.detail;status=1 if kind=='read'else 2
            fault_before=before;fault_after=frame(uc);break
        trace.append([pc,code[pc].hex()])
    else:raise RuntimeError('new finite GPIO instruction budget exhausted')
    final=frame(uc)
    return dict(status=status,stop=int(final['pc'],0),missing=missing,width=width,value=int(final['x'][0],0),
        returned=status==0 and int(final['pc'],0)==RETURN,initial_frame=initial,frame=final,
        initial_ram=data['ram'],ram_overlay=pack(bus.memory),initial_device_io=data['port'],device_io=bus.port,
        accesses=bus.accesses,strict=bus.strict,trace=trace,instructions_retired=len(trace),
        original_word_engine='Unicorn AArch64; raw target words',target_saved_before_C=True,
        fault_instruction_initial_frame=fault_before,raw_Unicorn_fault_frame=fault_after)


def c_reference(library,data):
    bus=LeafBus(data['ram'],data['port']);errors=[]
    @Read
    def read(_,pc,address,width,out):
        try:out[0]=int.from_bytes(bus.read(pc,address,width),'little');return 1
        except Missing:return 0
        except Exception as error:errors.append(repr(error));return 0
    @Write
    def write(_,pc,address,width,value):
        try:bus.write(pc,address,value.to_bytes(width,'little'));return 1
        except Missing:return 0
        except Exception as error:errors.append(repr(error));return 0
    callbacks=Bus(None,read,read,write,Action());result=Result();case=data['case']
    status=library.runtime_gpio_io_reference(C.byref(callbacks),case['entry'],OBJECT,case['index'],case['value'],RETURN,C.byref(result))
    return dict(status=status,result=plain(result),result_bytes=bytes(result).hex(),accesses=bus.accesses,
        strict=bus.strict,errors=errors,ram_overlay=pack(bus.memory),device_io=bus.port)


def nonstack(rows):return[row for row in rows if not STACK<=row[2]<STACK+0x1000]
def nonstack_ram(rows):return{a:b for a,b in unpack(rows).items()if not STACK<=a<STACK+0x1000}


def strict_frame(target):
    """A missing external read does not execute the original load.

    Unicorn's memory-hook exception can still zero its destination from the
    mapped dispatch scratch. Keep the original target immutable, recover the
    pre-instruction register from its cached original read/entry evidence,
    and retain the raw emulator Frame alongside this strict adapter result.
    """
    if target['status']!=1:return target['frame'],None
    if target.get('fault_instruction_initial_frame'):
        before=copy.deepcopy(target['fault_instruction_initial_frame'])
        return before,dict(source='saved frame immediately before failed original instruction',
            raw_frame=target['frame'],strict_frame=before)
    corrected=copy.deepcopy(target['frame']);pc=target['stop']
    if pc==0x88f4:
        register=0;value=target['initial_frame']['x'][0]
        evidence=dict(source='X0 entry receiver;88D8..88F0 contain no write to X0',entry=target['initial_frame']['x'][0])
    elif pc==0x88e4:
        register=8;value=target['initial_frame']['x'][8]
        evidence=dict(source='X8 entry value;88D8..88E0 contain no write to X8',entry=value)
    elif pc==0x8950:
        register=8;row=next(row for row in reversed(target['accesses'])if row[0]=='r'and row[1]==0x8944)
        value=hex(int.from_bytes(bytes.fromhex(row[4]),'little'))
        evidence=dict(source='last actual LDR X8 at8944;CMP/B.LS do not write X8',original_read=row)
    else:raise AssertionError(('strict read Frame adapter not implemented',hex(pc)))
    corrected['x'][register]=value
    return corrected,dict(source='cached original-word/data-access proof; no original or C instruction rerun',
        restored_register='X'+str(register),evidence=evidence,raw_frame=target['frame'],strict_frame=corrected)


def check(args):
    args.output.mkdir(parents=True,exist_ok=True);cases=definitions()
    if not args.cached_reference:
        assert not(args.output/'source.json').exists(),'consume saved targets/C results with --cached-reference'
        save(args.output/'experiment.json',dict(
            hypothesis='target GPIO leaves read each supplied object count/base, access exactly one32-bit Device location for valid indices and reach their original assertion call for invalid indices',
            cases=len(cases),scope=['0x88d8','0x8998'],old_constructor_RTOScases=0,main_runtime_replay=0,
            Device_input='independent finite software observations and write-only sinks; no normal RAM backing/readback',
            comparison='original raw-word Unicorn targets saved before independent C calls; complete nonstack RAM/ordered accesses/Device/return or strict boundary',
            actual_hardware_observations=0,new_finite_function_ABIs=True))
        raw=args.payload.read_bytes();segments,_=image(raw);lo,hi=GET,0x8998
        segment=next(s for s in segments if s[1]<=lo and hi<=s[1]+s[3]);offset=segment[2]+lo-segment[1]
        words=[[i.address,i.bytes.hex(),i.mnemonic,i.op_str]for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(raw[offset:offset+hi-lo],lo)]
        position=32;identifier=None
        for _ in range(struct.unpack_from('<I',raw,16)[0]):
            command,size=struct.unpack_from('<II',raw,position)
            if command==0x1b:identifier=str(uuid.UUID(bytes=raw[position+8:position+24]))
            position+=size
        save(args.output/'source.json',dict(payload=str(args.payload),UUID=identifier,windows=[[lo,hi]],words=words,
            count_field='object+40,u64',base_field='object+48,u64',getter_pc=0x88f4,setter_pc=0x8954,
            assertion_call_boundary={'getter':0x892c,'setter':0x898c,'callee':0x291a4}))
        code={pc:bytes.fromhex(word)for pc,word,_,_ in words}
        for case in cases:
            data=finite_input(case);compressed(args.output/(case['name']+'-input.json.gz'),data)
            target=original(code,data);compressed(args.output/(case['name']+'-target.json.gz'),target)
        # All original targets now exist before compiling or executing C.
        library=args.output/'reference.so'
        built=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
            str(Path(__file__).with_suffix('.c')).replace('_check.c','.c'),'-o',str(library)],text=True,capture_output=True)
        (args.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
        lib=C.CDLL(str(library.resolve()));lib.runtime_gpio_io_reference.argtypes=[C.POINTER(Bus),U,U,U,U,U,C.POINTER(Result)]
        lib.runtime_gpio_io_reference.restype=C.c_int
        for case in cases:
            data=load(args.output/(case['name']+'-input.json.gz'))
            observed=c_reference(lib,data);compressed(args.output/(case['name']+'-C.json.gz'),observed)
    reports=[]
    for case in cases:
        name=case['name'];target=load(args.output/(name+'-target.json.gz'));observed=load(args.output/(name+'-C.json.gz'))
        result=observed['result'];assert not observed['errors'],(name,observed['errors'])
        canonical,adapter=strict_frame(target)
        if adapter:save(args.output/(name+'-strict-frame-adapter.json'),adapter)
        assert observed['status']==result['status']==target['status'],(name,result,target['status'])
        assert[result[key]for key in ('value','stop','missing','width','returned')]==[
            int(canonical['x'][0],0),target['stop'],target['missing'],target['width'],target['returned']],(name,result,canonical)
        actual,wanted=nonstack(observed['accesses']),nonstack(target['accesses'])
        if actual!=wanted:
            i=next((i for i,(a,b)in enumerate(zip(actual,wanted))if a!=b),min(len(actual),len(wanted)))
            save(args.output/(name+'-first-access-difference.json'),dict(index=i,actual=actual,expected=wanted))
            raise AssertionError((name,'ordered nonstack accesses',i))
        assert nonstack_ram(observed['ram_overlay'])==nonstack_ram(target['ram_overlay']),(name,'complete nonstack RAM')
        assert observed['device_io']==target['device_io'],(name,'ordered independent Device port state')
        assert observed['strict']==target['strict'],(name,'strict missing-input transaction')
        assert result['reads']==sum(row[0]=='r'for row in actual)and result['writes']==sum(row[0]=='w'for row in actual)
        if target['returned']:
            assert target['frame']['x'][19:30]==target['initial_frame']['x'][19:30]
            assert target['frame']['sp']==target['initial_frame']['sp']
        assert target['frame']['q']==target['initial_frame']['q']
        reports.append(dict(name=name,status='PASS',entry=hex(case['entry']),count=case['count'],index=hex(case['index']),
            returned=bool(result['returned']),value=hex(result['value']),stop=hex(result['stop']),missing=hex(result['missing']),
            width=result['width'],reads=result['reads'],writes=result['writes'],
            original_retired_instructions=target['instructions_retired'],device_transactions=target['device_io']['transactions']))
    save(args.output/'cases.json',reports)
    checks=dict(status='PASS_GPIO_IO_ORIGINAL_WORDS_AND_C',cases=len(reports),
        original_retired_instructions=sum(row['original_retired_instructions']for row in reports),
        new_original_word_Unicorn_ABIs=len(reports),independent_C_ABIs=len(reports),
        complete_nonstack_RAM_ordered_access_Device_equal=True,
        strict_assertion_callee='291A4 at892C/898C',old_constructor_RTOScases=0,main_runtime_replay=0,
        actual_hardware_observations=0,successful_callee_services=0,Device_RAM_backing=0,
        strict_read_Frame_adapters='saved separately; immutable raw Unicorn results and original read evidence retained')
    save(args.output/'checks.json',checks);print(json.dumps(checks));return checks


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    parser.add_argument('--output',type=Path,default=Path('../../ane-gpio-io'))
    parser.add_argument('--cached-reference',action='store_true')
    check(parser.parse_args())
