"""State-independent early VM producers for another caller's own Bus/PAC.

This module imports no VM checkpoint, RAM, Frame, architecture object or token.
Only target words/cases and explicit function-entry/storage contracts leave it.
"""
import json,pathlib,re
KERNEL=0xfffffe0000000000
STEAL_ENTRY=KERNEL+0x873539c
MAP_INIT_ENTRY=KERNEL+0x8735094
CRAM_ENTRY=KERNEL+0x8731890

def function_abi(entry,stack_base,stack_size,return_pc):
    """Caller provides finite stack storage and keeps its own suspended Frame."""
    if entry not in(STEAL_ENTRY,MAP_INIT_ENTRY):raise ValueError('full producer entry required')
    if stack_base%16 or stack_size<0x1000 or stack_size%16:raise ValueError('aligned finite stack')
    return dict(pc=entry,sp=stack_base+stack_size-0x100,x30=return_pc)

def producer_static_storage(kernel=KERNEL):
    """Image-owned zero startup arrays, not injected freelists or free pages.

    The recipient must use its own actual image/BSS backing and retain existing
    contents. The producer writes metadata, buddy free lists and pool bounds.
    """
    return tuple(dict(base=kernel+base,size=size,purpose=purpose)for base,size,purpose in(
        (0xac20000,0x4000,'zba_chunk_startup'),
        (0xac28000,0xc000,'zone_early_pages_to_cram, three static image pages'),
        (0xac1be20,0x30,'zone_early_meta_array_startup, three16B rows')))

def vm_map_fixup_fields(kernel=KERNEL):
    """Resolve the recipient image's own block invokes using its own IA PAC.

    Fields are address-diversified full-field-address invoke modifiers. They
    correspond to the reserved entry-zone and holes-zone setup callbacks.
    """
    return(kernel+0x79d6768,kernel+0x79d67a8)

def target_words(run_root,include_retained=False):
    receipt=json.loads((pathlib.Path(run_root)/'source-receipt.json').read_text())
    return {int(row[0],16):bytes.fromhex(row[1])for fn in receipt['functions']
        if include_retained or fn['name'].startswith('early_vm_')for row in fn['words']}

def target_cases(run_root,include_retained=False):
    wanted=target_words(run_root,include_retained)
    return [line for line in(pathlib.Path(run_root)/'lifted.inc').read_text().splitlines()
        if(match:=re.match(r'case (0x[0-9a-f]+)ULL:',line))and int(match[1],16)in wanted]

def integration_order():
    return dict(entries=[STEAL_ENTRY,MAP_INIT_ENTRY],
        actual_parameters='no caller arguments; target selects3x16KiB static inventory',
        dependencies=['recipient reserved-zone defaults and CPU/stat storage',
            'recipient spin/mutex/PAC providers and immutable block fixups',
            'existing zone_create_ext/common allocator target dependencies, available via include_retained=True'],
        paused_frame_policy='keep recipient Frame/stack/PAC; restore only that recipient caller after producers',
        duplicate_zone_policy='resume its archived87350ec continuation if15/16 were already created; full init panics on duplicate reserved zones',
        producer_scope='explicit function-level startup component, enclosing VM bootstrap not executed')
