"""Inspect the original AP platform stores and DT helpers without exporting RAM."""
from monitor_cpu_pe import BASE,GLOBALS
from monitor_cpu_rows_target import rows
from monitor_cpu_revision_target import revision_target


def events(accesses):
    # Scalarize vector loads exactly as in the existing AP memory comparison.
    # Both callers have private stack frames with different saved registers.
    return [(op,pc,a,n,data) for op,pc,a,n,data in rows.selection.public_accesses(accesses)
            if not rows.selection.STACK-0x4000<=a<rows.selection.STACK]


class Comparison:
    def __init__(self):
        self.live={stage:[] for stage in (1,2,3)}
        self.reference={}

    def capture_pe(self,pe):
        cells=rows.memory(pe['blocks'])
        self.globals=b''.join(rows.cpu.read(cells,BASE+a,n) for a,n in GLOBALS)
        self.reference[1]=events(pe['accesses'])

    def capture_lookup(self,raw,parser,binding):
        ops=parser['accesses']
        start=next(i for i,row in enumerate(ops) if row[1]==BASE+0x8700a58)
        end=next(i for i,row in enumerate(ops) if row[1]==BASE+0x815b82c)
        assert start<end
        self.reference[2]=events(ops[start:end])
        self.cpus,=[int.from_bytes(bytes.fromhex(data),'little') for mode,pc,_,_,data in ops
                    if mode=='r' and pc==BASE+0x815b838]
        # A separate target skip-tree entry measures the selected interval.
        # It receives the same platform globals and the actual lookup pointer.
        arg=rows.abi(raw,rows.memory(parser['blocks']),rows.selection.boot.dt.SKIPTREE,0x110000)
        arg['registers'][0]=self.cpus
        arg['registers'][30]=arg['stop_pc']
        guest=rows.group.original(arg,*binding,limit=80000)
        assert not guest['status'] and guest['stop']==arg['stop_pc'],('extent',hex(guest['stop']))
        self.cpus_end=guest['frame']['x'][0]
        self.extent_words=guest['instructions']
        self.reference[3]=events(guest['accesses'])

    def capture_revision(self,raw,exhausted,tail):
        self.revision=revision_target(raw,exhausted,tail)

    def observe(self,_,stage,write,pc,address,width,value):
        self.live[stage].append(('w' if write else 'r',pc,address,width,value.to_bytes(width,'little').hex()))

    def compare(self,state):
        pe=state.platform
        assert state.attempted&4194304 and pe.stage==4 and not pe.status
        assert bytes(pe.globals)==self.globals
        assert (pe.cpus,pe.cpus_end)==(self.cpus,self.cpus_end)
        assert (pe.cpus,pe.cpus_end)==(state.inventory.cpus,state.inventory.cpus_end)
        assert pe.highest_tree_end<=pe.serialized<pe.capacity
        for stage,expected in self.reference.items():
            actual=self.live[stage]
            if expected!=actual:
                i=next((i for i,pair in enumerate(zip(expected,actual)) if pair[0]!=pair[1]),
                       min(len(actual),len(expected)))
                # Omit values, including command and private storage.
                raise AssertionError(('platform event',stage,i,len(expected),len(actual),
                    [row[:4] for row in expected[i:i+2]],[row[:4] for row in actual[i:i+2]]))
        assert (pe.pe_events,pe.lookup_events,pe.extent_events)==tuple(map(len,self.live.values()))
        rev=state.revision
        assert state.attempted&8388608 and not rev.status
        assert bytes(rev.info)==self.revision['info']
        assert all(getattr(rev,key)==self.revision[key] for key in ('revision','arm_io','search_cursor'))
        assert not any(rev.info[0x28:0x38])
        return dict(globals_equal=len(self.globals),ordered_public_events_equal=True,
                    platform=pe.summary(),extent_words=self.extent_words,
                    revision_info_equal=len(rev.info),revision_words=self.revision['words'],
                    revision_accesses=self.revision['accesses'],publication=rev.summary(pe.tree))
