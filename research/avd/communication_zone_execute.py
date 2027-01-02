"""Original A64 runner with an explicit per-Bus system-register bank.

Only decoded MRS/MSR are interpreted as architectural operations. Every other
instruction executes unchanged in the existing Unicorn runner. Missing atomic
read operands are rejected before the atomic instruction is issued.
"""
from __future__ import annotations
import copy
import capstone
from capstone import arm64 as A
from decode_request_execute import execute as raw_execute


def sites(code):
    md=capstone.Cs(capstone.CS_ARCH_ARM64,0);md.detail=True;architecture={};atomics={}
    for pc,raw in code.items():
        if len(raw)!=4:continue
        i=next(md.disasm(raw,pc))
        if i.mnemonic in ('mrs','msr'):
            operands=[v.strip()for v in i.op_str.split(',')]
            architecture[pc]=dict(op=i.mnemonic,register=operands[1]if i.mnemonic=='mrs'else operands[0],
                x=int((operands[0]if i.mnemonic=='mrs'else operands[1])[1:]),bytes=raw.hex())
        if i.mnemonic.startswith(('ldxr','ldaxr','ldar','ldadd','ldclr','ldset','ldeor','cas','swp')):
            memory=next(o for o in i.operands if o.type==A.ARM64_OP_MEM)
            first=i.reg_name(i.operands[0].reg)
            atomics[pc]=dict(base=i.reg_name(memory.mem.base),offset=memory.mem.disp,
                width=4 if first.startswith('w')else 8)
    return architecture,atomics


def execute(code,incoming,bus,registers,*,boundaries=()):
    architecture,atomics=sites(code);f=copy.deepcopy(incoming)
    trace=[];events=[];publications=[];count=0;exempt=None
    for _ in range(10000):
        barriers=set(boundaries)|set(architecture)|set(atomics)
        if exempt is not None:barriers.discard(exempt)
        r=raw_execute(code,f,bus,boundaries=tuple(barriers))
        trace.extend(r['trace']);events.extend(r['architecture_events']);count+=r['retired_instructions']
        f=r['frame'];exempt=None;pc=f['pc']
        if r['stop']['kind']!='component_boundary'or pc in boundaries:break
        if pc in atomics:
            s=atomics[pc];base=f['sp']if s['base']=='sp'else f['x'][int(s['base'][1:])]
            a=(base+s['offset'])&((1<<64)-1);n=s['width']
            missing=next((a+j for j in range(n)if a+j not in bus.memory),None)
            if missing is not None:
                r['stop']=dict(kind='memory',pc=pc,address=a,width=n,first_missing=missing);break
            exempt=pc;continue
        a=architecture[pc];name=a['register']
        if a['op']=='mrs':
            if name not in registers:
                r['stop']=dict(kind='system_register',pc=pc,operand=name,register_bank='same component Bus',source='not yet published');break
            value=registers[name];f['x'][a['x']]=value
        else:
            value=f['x'][a['x']];registers[name]=value
            publications.append(dict(pc=pc,bytes=a['bytes'],register=name,value=value,source='actual target MSR source register'))
        events.append(dict(pc=pc,op=a['op'],register=name,value=value,origin='same Bus architectural operation'))
        trace.append(dict(pc=pc,bytes=a['bytes']));count+=1;f['pc']=pc+4
    else:raise RuntimeError('architectural boundary budget')
    r.update(frame=f,trace=trace,architecture_events=events,retired_instructions=count,
        registers=dict(registers),publications=publications)
    return r
