"""Checkpoint-free target contract for another component's own Bus/Frame.

This module never imports the VM experiment's RAM, PAC tokens or thread.
"""
import json,pathlib,re
B=0xfffffe0000000000

def function_abi():
    return dict(entry=B+0x8733e94,name='kmem_init',arguments=['start','end'],
        diagnostic_only_on_this_arm64_target=True,
        output_global=B+0x7ad2798,kernel_pmap_store=B+0xab81820,
        caller_reload_pair=[B+0x8732308,B+0x873230c],
        prerequisites=['own completed early VM zones15/16/17 and free inventory',
            'own thread/CPU/PAC and explicit writable initializer stack',
            'pmap_bootstrap must publish kernel_pmap_store.pmap_pt_attr',
            'arm_vm_init must produce max_mem from mem_size before user-wire-limit calculation'],
        preserved_boot_scope='caller remains responsible for unexecuted boot prerequisites')

def target_words(run_root):
    receipt=json.loads((pathlib.Path(run_root)/'source-receipt.json').read_text())
    return {int(word[0],16):bytes.fromhex(word[1])for fn in receipt['functions']
        if fn['name']!='retained'for word in fn['words']}

def target_cases(run_root):
    selected=target_words(run_root);result={}
    for line in(pathlib.Path(run_root)/'lifted.inc').read_text().splitlines():
        match=re.match(r'case (0x[0-9a-f]+)ULL:',line)
        if match and int(match[1],16)in selected:result[int(match[1],16)]=line
    if set(result)!=set(selected):raise ValueError('new target case/word coverage differs')
    return result

def enter_abi(frame,*,stack_top,start,end,return_pc):
    """Install only explicit function-call registers on the caller's Frame.

    Storage and all prerequisite state are owned/produced by that caller.
    This entry does not produce or assert any successful return value.
    """
    if stack_top&15:raise ValueError('unaligned function ABI stack')
    frame.pc=B+0x8733e94;frame.sp=stack_top
    frame.x[0]=start;frame.x[1]=end;frame.x[30]=return_pc
    frame.error=frame.detail=0

def invoke(bus,arch,frame,*,artifact_root,run_root,stop_pc):
    from research.vm_upl_target.adapter import run
    return run(bus,arch,frame,stop_pc,artifact_root=artifact_root,run_root=run_root)
