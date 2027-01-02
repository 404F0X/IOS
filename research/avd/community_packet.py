"""Strict target packet producers and a new, explicit ABORT component input.

The retained packet=0x600000 Frame is preserved verbatim. A new component Bus
inherits only its captured bytes; target instructions construct an 80-byte
control command, select the actual inline slot, copy it, and call the real
sender/helper. The native DECODE producer separately stops on absent input.
"""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import struct
import sys

import capstone
import unicorn
from unicorn import arm64_const as ar

from locate import macho
from community_irq_copy import B, Bus as CopyBus, Missing, IB, DA, sign
from community_emulator import load_community
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sptm.owner_pac import authenticate48

IA = (0x9C481E36A72BD05F, 0x13F806B29A5DE47C)
VTABLE = B + 0x7B59E38
NEW_STACK, NEW_STACK_END = 0x760000, 0x764000
RETURN = 0x7FFF9100
RANGES = ((0x895E7D4,0x895E844), (0x895EC4C,0x895ED74),
          (0x895ED74,0x895EE98), (0x895F164,0x895F1AC),
          (0x895FBB4,0x895FC10), (0x89D90E4,0x89D9100),
          (0x89D951C,0x89D97C4), (0x89D98EC,0x89D9A98),
          (0x89D9B80,0x89D9CDC), (0x89D9E54,0x89DA078),
          (0x89DA288,0x89DA364), (0x89DAAC0,0x89DAAD4),
          (0x89602A8,0x8960358), (0x7FC0A50,0x7FC0B2C))


class Image:
    def __init__(self, path):
        self.raw = Path(path).read_bytes()
        self.outer = macho(self.raw)
        self.images = [macho(self.raw, e['file_offset']) for e in self.outer['entries']
                       if e['id'] in ('com.apple.driver.AppleAVD','com.apple.kernel')]
        self.md = capstone.Cs(capstone.CS_ARCH_ARM64,0)
        self.md.detail = True

    def read(self, address, width):
        segments = [s for im in self.images for s in im['segments']
                    if s['va'] <= address and address+width <= s['va']+s['file_size']]
        if len(segments) != 1:
            raise ValueError(f'not uniquely backed target image bytes: {address:x}')
        s = segments[0]
        offset = s['file_offset']+address-s['va']
        return self.raw[offset:offset+width]

    def fixup(self, address):
        """Walk only the format8 page containing the requested vtable field."""
        raw = self.raw
        offset, blob = 32, None
        for _ in range(struct.unpack_from('<I',raw,16)[0]):
            command,size = struct.unpack_from('<II',raw,offset)
            if command == 0x80000034:blob=struct.unpack_from('<I',raw,offset+8)[0]
            offset += size
        assert blob is not None
        starts=blob+struct.unpack_from('<I',raw,blob+4)[0]
        cache_base=B+0x7004000
        for segment in range(struct.unpack_from('<I',raw,starts)[0]):
            relative=struct.unpack_from('<I',raw,starts+4+segment*4)[0]
            if not relative:continue
            info=starts+relative
            size,page,fmt,segoff,maxptr,count=struct.unpack_from('<IHHQIH',raw,info)
            page_index=(address-cache_base-segoff)//page
            if fmt!=8 or not 0<=page_index<count:continue
            first=struct.unpack_from('<H',raw,info+22+page_index*2)[0]
            assert first != 0xffff and not first&0x8000
            pc=cache_base+segoff+page_index*page+first
            walked=[]
            while True:
                word=int.from_bytes(self.read(pc,8),'little')
                walked.append(pc)
                if pc==address:
                    assert word>>30&3 == 0
                    return dict(field=address,raw=word,target=cache_base+(word&0x3fffffff),
                        auth=word>>63,key=word>>49&3,diversity=word>>32&0xffff,
                        addrdiv=word>>48&1,page_chain=walked)
                step=(word>>51)&0xfff
                if not step:break
                pc += step*4
        raise ValueError(f'not a target chained-fixup member: {address:x}')

    def code(self):
        code, rows = {}, []
        for a,z in RANGES:
            for i in self.md.disasm(self.read(B+a,z-a),B+a):
                code[i.address]=bytes(i.bytes)
                rows.append(dict(pc=i.address,bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str))
        return code,rows


class Bus(CopyBus):
    def write(self,pc,address,width,value):
        if NEW_STACK<=address and address+width<=NEW_STACK_END:
            for j,byte in enumerate((value&((1<<(width*8))-1)).to_bytes(width,'little')):
                self.memory[address+j]=byte
            self.accesses.append(dict(op='write',pc=pc,address=address,width=width,value=value))
        else:
            super().write(pc,address,width,value)


def registers(machine):
    return dict(x=[machine.reg_read(getattr(ar,f'UC_ARM64_REG_X{j}')) for j in range(31)],
                q=[machine.reg_read(getattr(ar,f'UC_ARM64_REG_Q{j}')) for j in range(32)],
                sp=machine.reg_read(ar.UC_ARM64_REG_SP),pc=machine.reg_read(ar.UC_ARM64_REG_PC),
                nzcv=machine.reg_read(ar.UC_ARM64_REG_NZCV),
                fpcr=machine.reg_read(ar.UC_ARM64_REG_FPCR),fpsr=machine.reg_read(ar.UC_ARM64_REG_FPSR))


def execute(code, incoming, bus, *, boundaries=()):
    machine=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM)
    machine.ctl_set_cpu_model(ar.UC_CPU_ARM64_MAX)
    pages=set()
    def admit(address):
        page=address&~4095
        if page not in pages:
            machine.mem_map(page,4096);pages.add(page)
    for pc,data in code.items():admit(pc);machine.mem_write(pc,data)
    for a in (NEW_STACK_END-0x1000,0x500000,0x510000,0x600000,0x680000):admit(a)
    for a in boundaries:admit(a)
    for a,v in bus.memory.items():admit(a);machine.mem_write(a,bytes([v]))
    for j,v in enumerate(incoming['x']):machine.reg_write(getattr(ar,f'UC_ARM64_REG_X{j}'),v)
    for j,v in enumerate(incoming.get('q',[])):machine.reg_write(getattr(ar,f'UC_ARM64_REG_Q{j}'),v)
    for name in ('sp','nzcv','fpcr','fpsr'):
        if name in incoming:machine.reg_write(getattr(ar,'UC_ARM64_REG_'+name.upper()),incoming[name])
    md=capstone.Cs(capstone.CS_ARCH_ARM64,0);md.detail=True
    trace,events=[],[]
    bus.stop=None
    def halt(detail):
        if bus.stop is None:bus.stop=detail
        machine.emu_stop()
    def reg(name):
        name={'fp':'x29','lr':'x30'}.get(name,name)
        if name in ('xzr','wzr'):return 0
        return machine.reg_read(getattr(ar,'UC_ARM64_REG_'+name.upper()))
    def put(name,value):machine.reg_write(getattr(ar,'UC_ARM64_REG_'+name.upper()),value)
    def authenticate(pointer,modifier,key,pc,op):
        value,ok=authenticate48(pointer,modifier,*key,algorithm='qarma5',version='base')
        events.append(dict(pc=pc,op=op,pointer=pointer,modifier=modifier,value=value,authenticated=ok))
        if not ok:halt(dict(kind='authentication',pc=pc,op=op))
        return value
    def instruction(uc,pc,size,user):
        if pc in boundaries:halt(dict(kind='component_boundary',pc=pc));return
        if pc not in code:halt(dict(kind='unbound_code',pc=pc));return
        if len(trace)>=2000:halt(dict(kind='instruction_budget',pc=pc));return
        i=next(md.disasm(code[pc],pc));m=i.mnemonic
        trace.append(dict(pc=pc,bytes=code[pc].hex()))
        if m.startswith(('ldr','ldur','ldp','ldnp')):
            mem=next((o.mem for o in i.operands if o.type==capstone.arm64.ARM64_OP_MEM),None)
            if mem is None or mem.index:halt(dict(kind='unsupported_load_address',pc=pc));return
            address=reg(i.reg_name(mem.base))+mem.disp
            first=i.reg_name(i.operands[0].reg)
            first={'fp':'x29','lr':'x30'}.get(first,first)
            width=1 if m.endswith('b') else 2 if m.endswith('h') else {'x':8,'w':4,'q':16,'d':8,'s':4}[first[0]]
            if m.startswith(('ldp','ldnp')):width*=2
            missing=next((address+j for j in range(width) if address+j not in bus.memory),None)
            if missing is not None:
                halt(dict(kind='memory',pc=pc,address=address,width=width,first_missing=missing));return
        if m=='pacibsp':
            pointer,modifier=reg('x30'),reg('sp');value=sign(pointer,modifier,IB)
            put('x30',value);put('pc',pc+4)
            events.append(dict(pc=pc,op=m,pointer=pointer,modifier=modifier,value=value))
        elif m in ('autibsp','retab'):
            value=authenticate(reg('x30'),reg('sp'),IB,pc,m)
            if bus.stop is None:put('x30',value);put('pc',value if m=='retab' else pc+4)
        elif m in ('pacda','autda'):
            a,z=[i.reg_name(o.reg) for o in i.operands]
            value=sign(reg(a),reg(z),DA) if m=='pacda' else authenticate(reg(a),reg(z),DA,pc,m)
            if bus.stop is None:put(a,value);put('pc',pc+4)
            if m=='pacda':events.append(dict(pc=pc,op=m,value=value))
        elif m in ('blraa','braa'):
            a,z=[i.reg_name(o.reg) for o in i.operands]
            value=authenticate(reg(a),reg(z),IA,pc,m)
            if bus.stop is None:
                if m=='blraa':put('x30',pc+4)
                put('pc',value)
    def read(uc,access,address,size,value,user):
        try:value=bus.read(reg('pc'),address,size)
        except Missing as exc:halt(exc.detail);return
        uc.mem_write(address,value.to_bytes(size,'little'))
    def write(uc,access,address,size,value,user):
        try:bus.write(reg('pc'),address,size,value)
        except Missing as exc:halt(exc.detail)
    machine.hook_add(unicorn.UC_HOOK_CODE,instruction)
    machine.hook_add(unicorn.UC_HOOK_MEM_READ,read)
    machine.hook_add(unicorn.UC_HOOK_MEM_WRITE,write)
    try:machine.emu_start(incoming['pc'],0)
    except unicorn.UcError as exc:
        if bus.stop is None:bus.stop=dict(kind='unicorn_error',pc=reg('pc'),error=str(exc))
    blocked=bus.stop['kind'] in ('memory','write_backing','authentication','unsupported_load_address')
    return dict(frame=registers(machine),stop=bus.stop,trace=trace,
                retired_instructions=len(trace)-int(blocked),architecture_events=events)


def run(kernel,previous,community,output,session_tag):
    output=Path(output);output.mkdir(parents=True,exist_ok=True)
    old=json.loads(Path(previous).read_text());original=copy.deepcopy(old['frame'])
    image=Image(kernel);code,rows=image.code()
    (output/'target-code.json').write_text(json.dumps(rows,indent=2)+'\n')
    bus=Bus();bus.memory={r['address']:r['value'] for r in old['memory']}
    base=copy.deepcopy(original);base['sp']=NEW_STACK_END-0x100;base['x'][30]=RETURN
    base['q']=[0xB0B00000+j for j in range(32)]
    cases=[]
    def stage(name,entry,assignments,*,boundaries=(),sp=None,meaning):
        f=copy.deepcopy(base);f['pc']=B+entry
        if sp is not None:f['sp']=sp
        for j,v in assignments.items():f['x'][j]=v
        bus.accesses=[]
        result=execute(code,f,bus,boundaries=boundaries)
        result.update(name=name,entry_abi=meaning,incoming_frame=f,
            memory=[dict(address=a,value=v) for a,v in sorted(bus.memory.items())],
            accesses=copy.deepcopy(bus.accesses),retained_original_helper_frame=original)
        (output/(name+'.json')).write_text(json.dumps(result,indent=2)+'\n')
        cases.append(result);return result
    receiver=original['x'][0]
    decode=stage('decode-producer',0x895EC4C,{0:receiver,1:0x680000,3:0,4:0,5:0},
        meaning='NEW_DECODE_COMPONENT_ARGUMENT_ADDRESSES; codec descriptor backing absent; no command body supplied')
    assert decode['stop']==dict(kind='memory',pc=B+0x895EC7C,address=0x680010,width=4,first_missing=0x680010)
    abort=stage('abort-producer',0x895F164,{0:receiver,1:session_tag},sp=NEW_STACK_END-0x300,
        meaning=f'NEW_OFFLINE_ABORT_REQUEST; explicit software session_tag={session_tag}; independent of missing native DECODE input')
    assert abort['stop']==dict(kind='memory',pc=B+0x895E7F0,address=B+0xAC86C50,width=4,first_missing=B+0xAC86C50)
    # The tracing callee has repurposed x20. Its real STP at 895e7d8 saved
    # enqueue's source pointer at the current SP; recover those written bytes.
    source=int.from_bytes(bytes(bus.memory[abort['frame']['sp']+j] for j in range(8)),'little')
    produced=bytes(bus.memory[source+j] for j in range(0x50))
    assert struct.unpack('<20I',produced)==((session_tag<<16)|2,)+(0,)*19
    assert all(source+0x50+j in bus.memory for j in range(16))  # Saved FP/LR, never command tail.
    (output/'abort-command-prefix.bin').write_bytes(produced)
    # Actual subclass post-base-constructor vptr writer, no base ctor replay.
    writer=stage('subclass-vptr-writer',0x89D90E4,{0:receiver},boundaries=(B+0x89D9100,),
        meaning='NEW_POST_BASE_CTOR_COMPONENT; original subclass vptr instructions only')
    assert writer['stop']['kind']=='component_boundary'
    fixups=[]
    for offset,target,diversity in ((0xB0,B+0x89DA288,0xEF36),(0xC0,B+0x89DAAC0,0x1E6E)):
        f=image.fixup(VTABLE+offset)
        assert (f['target'],f['diversity'],f['auth'],f['key'],f['addrdiv'])==(target,diversity,1,0,1)
        modifier=(f['field']&((1<<48)-1))|(diversity<<48)
        encoded=sign(target,modifier,IA).to_bytes(8,'little')
        bus.memory.update({f['field']+j:v for j,v in enumerate(encoded)})
        fixups.append(f)
    # The first enqueue invocation remains stopped inside its tracing callee.
    # This is an independent post-diagnostic copy component, not a forged return.
    enqueue=stage('enqueue-copy-component',0x895EE4C,{19:receiver,20:source},
        sp=NEW_STACK_END-0x700,boundaries=(B+0x895EE94,),
        meaning='NEW_POST_DIAGNOSTIC_COMPONENT; tracing callee not completed; x20 is the target-produced 80-byte command; same sparse Bus')
    assert enqueue['stop']==dict(kind='component_boundary',pc=B+0x895EE94)
    packet=receiver+0x5D0
    assert bytes(bus.memory[packet+j] for j in range(0x50))==produced
    assert all(packet+j not in bus.memory for j in range(0x50,0x60))
    sender=stage('native-getter-sender-helper',0x895FBB4,{19:receiver},sp=NEW_STACK_END-0x900,
        meaning='NEW_COMPONENT_CALLER_TAIL; actual inline getter -> actual sender -> actual helper; source=receiver+5d0, slot fields retained from original base ctor')
    assert sender['stop']==dict(kind='memory',pc=B+0x89602DC,address=0x510000,width=8,first_missing=0x510000)
    assert sender['frame']['x'][2]==(session_tag<<16)|2
    assert sender['frame']['x'][20]==packet+4
    assert sender['frame']['x'][19]==24
    assert not any(0x600000<=a<0x600060 for a in bus.memory)
    module,receipt=load_community(community)
    rendered=[]
    module.xxde(produced,print_fn=rendered.append)
    explanation=dict(commit=receipt['commit'],original_command_size=module.AVD_CM3_CMD_SIZE,
        original_abort_opcode=module.AVD_CM3_CMD_ABORT,
        original_get_cmd_addr_slot0=module.AVDEmulator.get_cmd_addr(None,0),
        target_get_cmd_addr_slot0=original['x'][21],actual_prefix_xxde=rendered,
        actual_header_bits=module.bitrepr32(struct.unpack_from('<I',produced)[0]),
        target_ring_stride=0x60,target_generic_prefix=0x50,target_codec_sram_stride=0x1814,
        differences='J293 command slot0=108eb30 and codec SRAM stride=e68; target slot0=1092cf4 and stride=1814; no community frame/IOVA constants injected')
    (output/'community-interpretation.json').write_text(json.dumps(explanation,indent=2)+'\n')
    (output/'target-fixups.json').write_text(json.dumps(fixups,indent=2)+'\n')
    (output/'retained-original-frame.json').write_text(json.dumps(original,indent=2)+'\n')
    assert old['frame']==original
    summary=dict(status='TARGET_PACKET_PREFIX_PRODUCED_PROVIDER_STOP',kernel=str(kernel),
        applicable_revision='target T8132 21G93/21G101 AP implementation; retained source checkpoint revision 0x198',
        input=dict(kind='NEW_OFFLINE_ABORT_REQUEST',session_tag=session_tag),
        original_packet_address=0x600000,new_actual_inline_packet_address=packet,
        target_produced_packet_prefix_bytes=80,unbacked_packet_tail_bytes=16,
        helper_consumed_source_words=1,provider_calls_completed=0,shared_sram_bytes_produced=0,
        decode_input_stop=decode['stop'],diagnostic_global_stop=abort['stop'],provider_stop=sender['stop'],
        original_helper_frame_preserved=True,old_reset_irq_copy_cases_reexecuted=0,
        new_retired_instructions=sum(x['retired_instructions'] for x in cases),
        components=[dict(name=x['name'],retired_instructions=x['retired_instructions'],stop=x['stop']) for x in cases],
        next_inputs=['native descriptor at producer x1 (+10 opaque u32 command field, +4 codec mode)',
                     'native session/command argument producer; offline ABORT tag is a new input',
                     'diagnostic counter at target global ac86c50 for uninterrupted enqueue',
                     'provider object/vptr at 510000 and eventual hardware write backing',
                     'target allocation provenance for command bytes +50..+5f'])
    (output/'results.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps(summary))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','previous','community','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--session-tag',type=lambda s:int(s,0),required=True,
        help='New offline ABORT request argument, not a recovered native value')
    a=p.parse_args()
    if not 0<=a.session_tag<=0xffff:p.error('session tag must fit the target BFI field')
    run(a.kernel,a.previous,a.community,a.output,a.session_tag)
