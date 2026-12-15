"""Explicit ordinary VFS buffer inputs for buf_invalidateblks, 21G93.

The existing vnode, registered operation vector, thread and stack are retained.
One idle BQ_LRU buffer is linked to the selected clean/dirty vnode list.
The primary caller uses flags=5 (WRITE_DATA | INVALIDATE_LOCKED).
"""
B = 0xfffffe0000000000
SOURCE, THREAD = B+0x17b10000, B+0x17b40000
BUFFER = B+0x19500000
QUEUE = B+0xabec340                 # bufqueues[BQ_LRU]
DESC = B+0xab316a8                   # vnop_bwrite_desc
SPANS = [(0x81850ec, 0x81858fc), (0x8182e50, 0x8182f94),
         (0x81c5fe8, 0x81c5ff4)]


def inventory(c,dirty,ops,actor):
    """Link a single ordinary buffer to both lists, preserving the live vnode."""
    from apfs_name_select_check import ctor, memory, put, value
    from apfs_name_handoff_check import produced_bytes

    m = memory(c['blocks'])
    assert value(m,SOURCE+0x80)==value(m,SOURCE+0x88)==0
    assert not value(m,SOURCE+0x5a,1)&1
    head = SOURCE+(0x88 if dirty else 0x80)
    for addr,n in [(BUFFER,0x120),(QUEUE,16),(B+0xabec318,8),(B+0xabec390,4)]:
        ctor.add(c,addr,n)
    put(c,head,BUFFER)
    put(c,BUFFER+0x18,head)
    put(c,BUFFER+0x28,QUEUE)
    put(c,BUFFER+0x48,1,4)
    put(c,BUFFER+0x4c,8 if dirty else 0,4)
    put(c,BUFFER+0x88,SOURCE)
    put(c,QUEUE,BUFFER)
    put(c,QUEUE+8,BUFFER+0x20)
    end = B+0x818418c
    if dirty:
        path = (ops/'C' if actor=='C' else ops)/f'ordinals-{actor}.json.gz'
        writer = B+0x8198400
        desc = produced_bytes(path,DESC,4,writer,writer)
        ordinal = int.from_bytes(bytes.fromhex(desc['data']),'little')
        assert ordinal==2
        ctor.add(c,DESC,4)
        put(c,DESC,ordinal,4)
        c.update(bwrite_ordinal=desc)
        end = value(m,value(m,SOURCE+0xd0)+ordinal*8)
        if end==B+0x81c5fe8:
            end = B+0x847121c  # real stub returns 45; rescan finds its busy buffer
    c.update(vnode_invalidate_input=dict(buffer=hex(BUFFER),dirty=dirty,queue=hex(QUEUE),
             head=hex(head),flags=5,end=hex(end),explicit_idle_buffer=True))
    return end
