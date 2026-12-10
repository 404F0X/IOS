"""Explicit ordered MPIDR observation for the existing89d5c function tail."""
import copy
from research.sptm.owner_pac import OwnerPACArch,authenticate48
from research.sptm_cpu_entry.words import WORDS
from .cpu_constructor_input import CPUConstructorInputArch,B,CPU_ARRAY,CPU_STRIDE

ENTRY=B+0x89e4c
RETURN=B+0x896c0
SIGN=B+0x89d5c
TAIL_WORDS={pc:WORDS[pc]for pc in range(0x89e4c,0x89e84,4)}


class CPUConstructorTailArch(CPUConstructorInputArch):
    def __init__(self,*args,architectural_reads=None,**kwargs):
        super().__init__(*args,**kwargs)
        self.architectural_reads=architectural_reads
        self.architectural_read_index=0

    def target_mrs(self,pc,word,register):
        c=self._bound(pc)
        if(pc,word,register)!=(ENTRY,WORDS[0x89e4c][0],'mpidr_el1'):
            self._stop(pc,'NEED_BOUND_CPU_CONSTRUCTOR_TAIL_ARCH_READ')
        k=self.architectural_reads
        if k is None:self._stop(pc,'NEED_EXPLICIT_CPU_CONSTRUCTOR_TAIL_ARCH_SAMPLE')
        if (not isinstance(k,dict) or set(k)!={'complete','world_bank','provenance','cpu_binding','samples'} or
            k['complete']is not True or k['world_bank']!=c['bank'] or
            not isinstance(k['provenance'],dict) or set(k['provenance'])!={'kind','description'} or
            k['provenance']['kind']not in('LAB','hardware-observation') or
            not isinstance(k['provenance']['description'],str) or not k['provenance']['description'] or
            not isinstance(k['cpu_binding'],dict) or
            set(k['cpu_binding'])!={'cpu_pointer','logical_index','mpidr_el1'} or
            not isinstance(k['samples'],list)):
            self._stop(pc,'NEED_BOUND_CPU_CONSTRUCTOR_TAIL_ARCH_CONTEXT')
        cpu=k['cpu_binding'];index=self.state['x'][20]
        if (type(index)is not int or not 0<=index<10 or type(cpu['logical_index'])is not int or
            cpu['logical_index']!=index or cpu['cpu_pointer']!=c['cpu_data_pointer'] or
            cpu['cpu_pointer']!=CPU_ARRAY+index*CPU_STRIDE or self.state['x'][8]!=cpu['cpu_pointer'] or
            type(cpu['mpidr_el1'])is not int or not 0<=cpu['mpidr_el1']<(1<<64)):
            self._stop(pc,'NEED_MATCHING_CPU_CONSTRUCTOR_TAIL_CPU_BINDING')
        i=self.architectural_read_index
        if i>=len(k['samples']):self._stop(pc,'NEED_NEXT_CPU_CONSTRUCTOR_TAIL_ARCH_SAMPLE')
        row=k['samples'][i]
        if (not isinstance(row,dict) or set(row)!={'pc','word','register','value'} or
            row['pc']!=pc or row['word']!=word or row['register']!=register or
            type(row['value'])is not int or row['value']!=cpu['mpidr_el1']):
            self._stop(pc,'NEED_MATCHING_CPU_CONSTRUCTOR_TAIL_ARCH_SAMPLE')
        self.memory.domain._record(self.memory.actor,'cpu-constructor-tail-architectural-read',pc,
            None,8,word=word,register=register,value=row['value'],cpu_binding=cpu,
            provenance=k['provenance'],sample_index=i)
        self.architectural_read_index+=1
        return row['value']

    def restore_produced_pac_context(self,*,entry_sp,saved_lr,receipt):
        """Restore the already executed original prologue, without re-signing RAM.

        The caller verifies saved_lr against the actual89d68 saved-write receipt.
        Authentication then binds that stored pointer to the admitted LAB key/SP.
        """
        self._bound(ENTRY)
        if (self.state['pc']!=ENTRY or self.state['sp']+0x50!=entry_sp or
            receipt!={'pc':B+0x89d68,'address':self.state['sp']+0x48,'value':saved_lr} or
            self.memory.backing.read(0,self.state['sp']+0x48,8)!=saved_lr.to_bytes(8,'little')):
            self._stop(ENTRY,'NEED_SAVED_CPU_CONSTRUCTOR_PROLOGUE_RECEIPT')
        signer=OwnerPACArch(self.provider,self.memory,self.state,config=self.key_b)
        config=signer._context(ENTRY)
        target,ok=authenticate48(saved_lr,entry_sp,config['key_lo'],config['key_hi'],
            algorithm=config['algorithm'],version=config['version'])
        if not ok or target!=RETURN:self._stop(ENTRY,'NEED_AUTHENTIC_CPU_CONSTRUCTOR_SAVED_LR')
        signer.SIGN_PC=SIGN;signer.SITES={SIGN:WORDS[0x89d5c][0]}
        signer.active_context=copy.deepcopy(config)
        self.local_signers[SIGN]=[signer]
        self.memory.domain._record(self.memory.actor,'cpu-constructor-produced-pac-context-restored',
            ENTRY,None,8,sign_pc=SIGN,saved_store_pc=receipt['pc'],original_sp=entry_sp,
            return_pc=target,stored_pointer_authenticated=True,prologue_reexecuted=False)
