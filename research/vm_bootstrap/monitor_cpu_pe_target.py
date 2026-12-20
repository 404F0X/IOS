"""Feed each original publication to the AP COPY, PE and CPU parser ABIs."""
from contextlib import closing
import struct

from monitor_boot_cpu import source
from monitor_cpu_first import SOURCE,saved
from monitor_cpu_rows_target import code,rows
import monitor_kernel_copy_check as copy


def inputs(phase,binding):
    known=source.load(source.handoff.LIVE/'monitor-input/checks.json')['phases'][phase]['known_tree_bytes']
    reader,options,_=source.install(phase,'target')
    with closing(reader):
        view=copy.Physical(reader,options)
        def pointer(a):
            return int.from_bytes(view.virtual(a,8),'little')
        debug=pointer(options.args+0x60)
        header=pointer(debug+16)
        assert view.virtual(debug,4)==b'DEBG' and view.virtual(header,4)==b'\xcf\xfa\xed\xfe'
        copied=copy.original(binding,view,header-0x4000+0x58258,options.args,0)
        boot=rows.cpu.read(copied['cells'],copy.ap.BOOT_COPY,0x480)
        root,capacity=struct.unpack_from('<QI',boot,96)
        assert root==pointer(options.args+8) and 0<known<=capacity
        tree=view.virtual(root,known)
    raw=saved('raw-input.json.gz')
    cells=rows.memory(raw['blocks'])
    # Remove the old stand-in tree and original COPY sources. PE takes the
    # target's post-COPY addresses, including its original capacity field.
    for start,size in ((raw['tree_address'],raw['tree_size']),(copy.ap.BOOT,0x480),(copy.ap.SPTM,0x188)):
        for a in range(start,start+size):
            cells.pop(a,None)
    for mode,_,a,n,_ in copied['accesses']:
        if mode=='w':
            rows.put(cells,a,rows.cpu.read(copied['cells'],a,n))
    assert not any(root+i in cells for i in range(known))
    rows.put(cells,root,tree)
    raw.update(blocks=rows.cpu.blocks(cells),tree_address=root,tree_size=known,
               cmdline=bool(boot[0x6c]),argument_table=rows.load(SOURCE.parent/'argument-table.json')['block'])
    return raw,boot,capacity,copied['instructions']


def run(phase,binding,*,capture_pe=None):
    sel=rows.selection
    raw,boot,capacity,copy_words=inputs(phase,binding)
    arg=sel.stage_input(raw,raw['blocks'],'pe')
    arg['return_sentinel']=arg['stop_pc']
    pe=sel.boot.layout.original(arg,*binding)
    assert not pe['status'] and pe['stop']==arg['stop_pc'],('pe',hex(pe['stop']),pe['strict'][:1])
    cells=rows.memory(pe['blocks'])
    root,size,end=struct.unpack('<QQQ',rows.cpu.read(cells,sel.boot.dt.ROOT,24))
    assert (root,size,end)==(raw['tree_address'],capacity,raw['tree_address']+capacity)
    assert rows.cpu.read(cells,copy.ap.BOOT_COPY,0x480)==boot
    if capture_pe is not None:
        capture_pe(pe)
    arg=sel.stage_input(raw,pe['blocks'],'parse')
    target=rows.group.original(arg,*binding,limit=80000)
    assert not target['status'] and target['stop']==sel.REGISTER,(
        'parse',hex(target['stop']),target['strict'][:1],target['pending'][:1])
    assert sel.REGISTER not in target['trace']
    final=rows.memory(target['blocks'])
    def loads(offset):
        return [int.from_bytes(bytes.fromhex(data),'little') for mode,pc,_,_,data in target['accesses']
                if mode=='r' and pc==sel.B+offset]
    cpus,=loads(0x815b838)
    mask,=loads(0x815b914)
    limit=int.from_bytes(rows.cpu.read(final,rows.SP+0x3c,4),'little')
    assert root<=cpus<root+raw['tree_size']
    report=dict(phase=phase,copy_words=copy_words,pe_words=pe['instructions'],
                parser_words=target['instructions'],serialized_bytes=raw['tree_size'],
                tree_capacity=capacity,cpus_offset=cpus-root,full_mask=mask==sel.FULL,
                cpu_limit=limit,command_bytes=boot.index(0,0x6c,0x46c)-0x6c,
                first_physical=target['frame']['x'][0],registration_pending=True)
    return report,boot,raw,target


if __name__=='__main__':
    binding=code()
    for phase in ('constructor','exit'):
        print(run(phase,binding)[0],flush=True)
