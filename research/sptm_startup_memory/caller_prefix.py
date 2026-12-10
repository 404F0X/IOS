"""Explicit caller-prefix ABI: real736f8 producer precedes a new75300 call.

The omitted736fc..74fa0 caller interval remains explicit.  Target register
and stack results are never patched; a new real callee prologue saves X20.
"""
import copy
from research.sptm.owner_pac import OwnerPACArch
from .post_counter import install as install_post,lab_context,B
from .caller_prefix_words import WORDS as DIAGNOSTIC_WORDS

PRODUCER=B+0x736f8
PRODUCER_END=PRODUCER+4
CALLER_ENTRY=B+0x74fa4
PREFIX_WORDS={0x736f8:(0xb0ffff34,'adrp x20, #0xfffffff027058000'),**DIAGNOSTIC_WORDS}


def new_invocation(p,old):
    """Retain architectural slots; renew only per-invocation protocol cursors."""
    arch=install_post(p,old,lab_context(p))
    arch.code_words.update(PREFIX_WORDS)
    if(arch.window or arch.control_window is not None or arch.counter_state['tlbi']is not None or
        arch.counter_state['dsb']is not None or arch.ctrr_control_state['read_index']!=18 or
        arch.ctrr_control_tail_state['write_index']!=5 or not arch.ctrr_control_tail_state['isb']):
        raise ValueError('completed prior75300 invocation required')
    before=dict(counter=copy.deepcopy(arch.counter_state),acc=copy.deepcopy(arch.ctrr_control_state),
        tail=copy.deepcopy(arch.ctrr_control_tail_state))
    arch.counter_state=copy.deepcopy(arch.counter_state)
    arch.counter_state.update(sample_index=0,requests=[],writes=[])
    arch.ctrr_control_state=copy.deepcopy(arch.ctrr_control_state)
    arch.ctrr_control_state.update(read_index=0,reads=[])
    arch.ctrr_control_tail_state=copy.deepcopy(arch.ctrr_control_tail_state)
    arch.ctrr_control_tail_state.update(write_index=0,writes=[],isb=False)
    assert arch.counter_state['registers']==before['counter']['registers']
    assert arch.ctrr_control_state['controls']==before['acc']['controls']
    for name in('raw_s3_6_c15_c8_5','pmcr1_gl1','gxf_enter_el1','sptm_vbar_gl1','active_mmu_gxf_config'):
        assert arch.ctrr_control_tail_state[name]==before['tail'][name]
    return arch,before


def active_signers(arch):
    return [dict(entry=entry,sign_pc=s.SIGN_PC,sites=s.SITES,active_context=s.active_context)
        for entry,stack in arch.local_signers.items()for s in stack]


def restore_signers(arch,rows):
    arch.local_signers={}
    for row in rows:
        entry=row['entry'];pc=row['sign_pc']
        if entry!=pc or arch.code_words.get(pc-B,(None,None))[1]!='pacibsp':
            raise ValueError('original PAC producer word required')
        signer=OwnerPACArch(arch.provider,arch.memory,arch.state,config=arch.key_b)
        signer.SIGN_PC=pc;signer.SITES={int(k):v for k,v in row['sites'].items()}
        signer.active_context=copy.deepcopy(row['active_context'])
        if signer._context(arch.state['pc'])!=signer.active_context:raise ValueError('saved effective PAC key context differs')
        arch.local_signers.setdefault(entry,[]).append(signer)
