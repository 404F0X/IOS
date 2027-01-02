"""New pre-pool alignment publisher; no old pool/consumer instructions run."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import mmu_runtime_channel_ipc_check as ipc
from mmu_runtime_callbacks_check import image,load,save
from mmu_runtime_timer_check import pack,unpack
from mmu_runtime_device_mapper_check import U,Read,Write,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_gpio_io_check import LeafBus,Missing
from mmu_runtime_thread_svc_check import beats

ENTRY,BOUNDARY,SOURCE,DESTINATION=0x2b86c,0x2b878,0xd9d7c,0x508710
WINDOWS=((0x2b86c,0x2b878),(0x3b590,0x3b5a8),(0x9595c,0x95968))
class Result(C.Structure):
    _fields_=[(n,U)for n in 'value stop missing width reads writes'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]

def declaration(raw,address,width):
    position=32
    for _ in range(struct.unpack_from('<I',raw,16)[0]):
        command,size=struct.unpack_from('<II',raw,position)
        if command==0x19:
            segment=raw[position+8:position+24].rstrip(b'\0').decode()
            for i in range(struct.unpack_from('<I',raw,position+64)[0]):
                p=position+72+80*i;section=raw[p:p+16].rstrip(b'\0').decode()
                va,length=struct.unpack_from('<QQ',raw,p+32)
                offset,align,reloff,nreloc,flags=struct.unpack_from('<IIIII',raw,p+48)
                if va<=address and address+width<=va+length:
                    file_offset=offset+address-va
                    return dict(segment=segment,section=section,address=hex(va),length=hex(length),
                        flags=hex(flags),section_file_offset=hex(offset),section_relocation_count=nreloc,
                        input_address=hex(address),input_width=width,file_offset=hex(file_offset),
                        data=raw[file_offset:file_offset+width].hex())
        position+=size
    raise KeyError(hex(address))

def reference(lib,data):
    memory=LeafBus(data['ram'],data['port']);errors=[]
    @Read
    def read(_,pc,address,width,out):
        try:out[0]=int.from_bytes(memory.read(pc,address,width),'little');return 1
        except Missing:return 0
        except Exception as e:errors.append(repr(e));return 0
    @Write
    def write(_,pc,address,width,value):
        try:memory.write(pc,address,value.to_bytes(width,'little'));return 1
        except Missing:return 0
        except Exception as e:errors.append(repr(e));return 0
    bus=Bus(None,read,read,write);r=Result()
    status=lib.runtime_channel_alignment_reference(C.byref(bus),data['entry'],data['return_pc'],C.byref(r))
    return dict(status=status,result=plain(r),errors=errors,accesses=memory.accesses,
        strict=memory.strict,ram_overlay=pack(memory.memory),device_io=memory.port,
        daif=data['daif'],actions=[])

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ancestor',type=Path,default=Path('../../ane-channel-pool-bootstrap/all-pools/producer-input.json.gz'))
    p.add_argument('--output',type=Path,default=Path('../../ane-channel-alignment'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--cached-reference',action='store_true');p.add_argument('--targets-only',action='store_true')
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    raw=a.payload.read_bytes();segments,_=image(raw);source_path=a.output/'source.json'
    if not source_path.exists():
        provenance=declaration(raw,SOURCE,4)
        assert provenance['segment']=='__DATA'and provenance['section']=='__data'
        assert int(provenance['flags'],16)&255==0 and provenance['section_relocation_count']==0
        words=[]
        for lo,hi in WINDOWS:
            segment=next(s for s in segments if s[1]<=lo and hi<=s[1]+s[3]);offset=segment[2]+lo-segment[1]
            words.extend([i.address,i.bytes.hex(),i.mnemonic,i.op_str]for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(raw[offset:offset+hi-lo],lo))
        save(source_path,dict(words=words,windows=WINDOWS,cold_file_declaration=provenance,
            ancestor=str(a.ancestor),cases=['native-word-missing','cold-file-destination-missing','cold-file-publisher'],
            lifecycle='new explicit cold/unpatched file-image alignment fragment before all-pools; actual native live DATA unknown',
            startup_chain='1CB34 ->3B6FC ->2B820 ->2B86C/3B590/9595C ->2B874',
            excludes='VM singleton/base/constructor completion and all old pool/consumer cases'))
        save(a.output/'experiment.json',dict(
            hypothesis='508710 is buffer alignment published by2B874 from the actual uint32 target DATA getter, not a page size or hardware-derived register',
            expected='native absent-word remains strict; explicit cold file8 is read/zero-extended by original getter and stored8B by original publisher before pool calls',
            old_raw_instructions_replayed=0,counter_or_MMIO_inputs=0,VM_outputs_imported=False))
    source=load(source_path)
    if not(a.output/'cold-file-publisher-input.json.gz').exists():
        ancestor=load(a.ancestor);ram=unpack(ancestor['ram'])
        assert all(SOURCE+j not in ram for j in range(4))and all(DESTINATION+j not in ram for j in range(8))
        data=copy.deepcopy(ancestor);data.update(entry=ENTRY,return_pc=BOUNDARY,sp=ancestor['sp']-0x100)
        assert all(data['sp']-0x10+j in ram for j in range(16)),'independent caller stack must already be backed'
        data['origin']='new independent2B86C fragment Frame before untouched1DC84 all-pools incoming Frame; same initial Bus, separate SP-100'
        for name in source['cases']:
            item=copy.deepcopy(data);memory=dict(ram)
            if name!='native-word-missing':memory.update(enumerate(bytes.fromhex(source['cold_file_declaration']['data']),SOURCE))
            if name=='cold-file-publisher':memory.update((DESTINATION+j,0xcc)for j in range(8))
            item['ram']=pack(memory);item['admissions']=dict(
                source='absent native live DATA'if name=='native-word-missing'else source['cold_file_declaration'],
                destination='8B unspecified CC raw writable storage, actual STR overwrites all bytes'if name=='cold-file-publisher'else'absent')
            compressed(a.output/(name+'-input.json.gz'),item)
    code={pc:bytes.fromhex(w)for pc,w,_,_ in source['words']};ins={pc:(m,o)for pc,_,m,o in source['words']}
    for name in source['cases']:
        target_path=a.output/(name+'-target.json.gz')
        if not target_path.exists():
            assert not a.cached_reference
            compressed(target_path,ipc.original(code,ins,load(a.output/(name+'-input.json.gz'))))
    if a.targets_only:
        print([(name,load(a.output/(name+'-target.json.gz'))['instructions_retired'])for name in source['cases']]);return
    if not a.cached_reference:
        library=a.output/'reference.so';unit=Path(__file__).with_name('mmu_runtime_channel_alignment.c')
        built=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(unit),'-o',str(library)],capture_output=True,text=True)
        (a.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
        lib=C.CDLL(str(library.resolve()));lib.runtime_channel_alignment_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(Result)]
        lib.runtime_channel_alignment_reference.restype=C.c_int
        for name in source['cases']:
            path=a.output/(name+'-C.json.gz')
            if not path.exists():compressed(path,reference(lib,load(a.output/(name+'-input.json.gz'))))
    rows=[]
    for name in source['cases']:
        t=load(a.output/(name+'-target.json.gz'));c=load(a.output/(name+'-C.json.gz'));r=c['result']
        assert not c['errors'],c['errors']
        assert(r['status'],r['stop'],r['missing'],r['width'])==(t['status'],t['stop'],t['missing'],t['width'])
        assert beats(ipc.nonstack(c['accesses']))==beats(ipc.nonstack(t['accesses']))
        assert ipc.nonstack_ram(c['ram_overlay'])==ipc.nonstack_ram(t['ram_overlay'])
        assert(c['strict'],c['device_io'],c['actions'],c['daif'])==(t['strict'],t['device_io'],t['actions'],t['daif'])
        assert bool(r['returned'])==t['returned']
        if t['returned']:assert r['value']==t['value']
        rows.append(dict(name=name,status='PASS',new_original_words=t['instructions_retired'],stop=hex(t['stop']),
            missing=hex(t['missing']),returned=t['returned'],alignment=r['value']if t['returned']else None,
            ordered_nonstack_beats=len(beats(ipc.nonstack(c['accesses'])))))
    # The next caller receives this same ancestor Frame, plus only actual
    # producer output. No all-pools or channel constructor has run here.
    ancestor=load(a.ancestor);target=load(a.output/'cold-file-publisher-target.json.gz')
    continued=copy.deepcopy(ancestor);continued.update(ram=target['ram_overlay'],port=target['device_io'],daif=target['daif'])
    continued['alignment_predecessor']=dict(target=str(a.output/'cold-file-publisher-target.json.gz'),
        caller_frame_restored_from=str(a.ancestor),producer_entry=hex(ENTRY),producer_boundary=hex(BOUNDARY),
        result_is_not_a_VM_constructor_return=True,unknown_native_word_retained=True)
    compressed(a.output/'all-pools-input-after-alignment.json.gz',continued)
    checks=dict(status='PASS_ALIGNMENT_REAL_PUBLISHER',rows=rows,new_original_words=sum(r['new_original_words']for r in rows),
        actual_published_alignment=8,page_size_global_written=False,all_pools_executed=0,old533_or44574_replayed=0,
        native_live_DATA_known=False,architecture_or_Device_inputs=0,VM_outputs_imported=False)
    save(a.output/'checks.json',checks);print(checks)

if __name__=='__main__':main()
