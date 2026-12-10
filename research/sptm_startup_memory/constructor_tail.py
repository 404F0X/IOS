"""Strict explicit architectural sample ABI for the real constructor tail."""
from .shared_export import SharedExportArch,B
from .constructor_tail_words import WORDS,FUNCTION_ENTRIES

ENTRY=B+0x760f0
RETURN=B+0x75d54


class ConstructorTailArch(SharedExportArch):
    def __init__(self,*args,architectural_reads=None,**kwargs):
        super().__init__(*args,**kwargs)
        self.code_words=dict(self.code_words);self.code_words.update(WORDS)
        self.function_entries=tuple(sorted(set(self.function_entries)|set(FUNCTION_ENTRIES)))
        self.architectural_reads=architectural_reads
        self.architectural_read_index=0

    def target_mrs(self,pc,word,register):
        # A sample is an explicit read result in this world, not host time or
        # an inferred timer state. Each ordered observation is consumed once.
        self._bound(pc)
        if (pc,word,register)!=(ENTRY,WORDS[0x760f0][0],'cntvctss_el0'):
            self._stop(pc,'NEED_IMPLEMENTED_CONSTRUCTOR_ARCH_READ')
        context=self.architectural_reads
        if context is None:self._stop(pc,'NEED_EXPLICIT_CONSTRUCTOR_ARCH_READ')
        if (not isinstance(context,dict) or
            set(context)!={'complete','world_bank','provenance','samples'} or
            context['complete'] is not True or context['world_bank']!=self._bound(pc)['bank'] or
            not isinstance(context['provenance'],dict) or
            set(context['provenance'])!={'kind','description'} or
            context['provenance']['kind'] not in('LAB','hardware-observation') or
            not isinstance(context['provenance']['description'],str) or not context['provenance']['description'] or
            not isinstance(context['samples'],list)):
            self._stop(pc,'NEED_BOUND_CONSTRUCTOR_ARCH_READ_CONTEXT')
        i=self.architectural_read_index
        if i>=len(context['samples']):self._stop(pc,'NEED_NEXT_CONSTRUCTOR_ARCH_READ_SAMPLE')
        sample=context['samples'][i]
        if (not isinstance(sample,dict) or set(sample)!={'pc','word','register','value'} or
            sample['pc']!=pc or sample['word']!=word or sample['register']!=register or
            type(sample['value']) is not int or not 0<=sample['value']<(1<<64)):
            self._stop(pc,'NEED_MATCHING_CONSTRUCTOR_ARCH_READ_SAMPLE')
        self.memory.domain._record(self.memory.actor,'constructor-explicit-architectural-read',pc,
            None,8,register=register,word=word,value=sample['value'],sample_index=i,
            provenance=context['provenance'])
        self.architectural_read_index+=1
        return sample['value']
