"""Reconnect the preserved real88770 frame to its new PA-backed body result."""
import copy
from research.sptm.owner_pac import OwnerPACArch,authenticate48
from .mapped_view import MappedViewArch,B
from .mapped_return_words import WORDS

ENTRY=B+0x89a70
RETURN=B+0x74f90
SIGN=B+0x88770
HARDWARE=B+0x6b7bc


class MappedReturnArch(MappedViewArch):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.code_words=dict(self.code_words);self.code_words.update(WORDS)

    def admit_produced_frame(self,proof):
        """Explicit component entry, using the intact target-produced stack.

        Rebind only SP/PC to the preserved enclosing frame, not its contents or
        saved LR/FP. The real tail loads those registers and performs RETAB.
        The preceding staged branch was entered on the unreturned diagnostic
        stack,0x70 below this actual88770 frame.
        """
        pc=self.state['pc'];self._bound(pc)
        if proof is None:self._stop(pc,'NEED_EXPLICIT_MAPPED_RETURN_COMPONENT_FRAME')
        expected={'complete','entry_sp','entry_lr','frame_sp','source_entry','receipts','first_misaligned_load'}
        if (not isinstance(proof,dict)or set(proof)!=expected or proof['complete']is not True or
            pc!=B+0x89a8c or proof['entry_lr']!=RETURN or
            proof['frame_sp']!=proof['entry_sp']-0xb0 or self.state['sp']+0x70!=proof['entry_sp']):
            self._stop(pc,'NEED_BOUND_ORIGINAL_88770_COMPONENT_FRAME')
        receipts=proof['receipts']
        expected_slots=[(B+0x88778+i*4,proof['frame_sp']+0x50+i*16+j*8)
            for i in range(6)for j in range(2)]
        if len(receipts)!=12:self._stop(pc,'NEED_ALL_ORIGINAL_88770_SAVED_REGISTERS')
        for row,(writer,address)in zip(receipts,expected_slots):
            if (set(row)!={'pc','address','bytes'}or row['pc']!=writer or row['address']!=address or
                len(bytes.fromhex(row['bytes']))!=8 or
                self.memory.backing.read(0,address,8)!=bytes.fromhex(row['bytes'])):
                self._stop(pc,'NEED_UNCHANGED_88770_PROLOGUE_SAVE_BYTES')
        saved_lr=int.from_bytes(bytes.fromhex(receipts[-1]['bytes']),'little')
        signer=OwnerPACArch(self.provider,self.memory,self.state,config=self.key_b)
        config=signer._context(pc)
        target,ok=authenticate48(saved_lr,proof['entry_sp'],config['key_lo'],config['key_hi'],
            algorithm=config['algorithm'],version=config['version'])
        if not ok or target!=proof['entry_lr']:self._stop(pc,'NEED_AUTHENTIC_ORIGINAL_88770_LR')
        signer.SIGN_PC=SIGN;signer.SITES={SIGN:self.code_words[SIGN-B][0]}
        signer.active_context=copy.deepcopy(config);self.local_signers[SIGN]=[signer]
        # This is an explicit component Frame handoff, not a target instruction
        # or a write to the preserved stack or physical backing.
        before=dict(pc=pc,sp=self.state['sp'],x29=self.state['x'][29],x30=self.state['x'][30])
        self.state['sp']=proof['frame_sp'];self.state['pc']=ENTRY
        self.caller.stack_context['sp_banks'][self.state['active_sp_bank']]=self.state['sp']
        self.memory.domain._record(self.memory.actor,'mapped-return-component-frame-admitted',None,None,0,
            before=before,entry_pc=ENTRY,frame_sp=self.state['sp'],entry_sp=proof['entry_sp'],
            sign_pc=SIGN,saved_lr_store_pc=receipts[-1]['pc'],saved_lr_address=receipts[-1]['address'],
            authenticated_return=target,source_entry=proof['source_entry'],
            saved_registers_host_written=False,physical_or_stack_bytes_written=False,
            prologue_reexecuted=False)

    def target_msr(self,pc,word,register,value):
        if pc!=HARDWARE:return super().target_msr(pc,word,register,value)
        self._bound(pc)
        if (word!=WORDS[HARDWARE-B][0]or register!='s3_6_c15_c1_0'or value!=1):
            self._stop(pc,'NEED_BOUND_GXF_INITIAL_CONTROL_WRITE')
        self._stop(pc,'NEED_EXPLICIT_GXF_CONTROL_WRITE_SERVICE')
