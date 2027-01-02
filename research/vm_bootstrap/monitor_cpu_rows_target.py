"""Continue a J717AP first-row snapshot in independent XNU row ABIs."""
import struct

from monitor_cpu_first import SOURCE, saved
import pmap_bootstrap_topology_rows_check as rows


OUT=SOURCE.parents[7]/'sptm-boot-region-transition-live/monitor-waiting-rows'


def code():
    bound=rows.load(SOURCE.parent/'source.json')
    assert bound['build']=='21G93'
    words={pc:bytes.fromhex(data) for pc,data,_,_ in bound['words']}
    decoded={pc:(op,args) for pc,_,op,args in bound['words']}
    return words,decoded


def target_rows(raw,first,binding,*,archive_template=False,after_offsets=None):
    assert raw['template_edit'] is None
    assert first['stop']==rows.selection.REGISTER and not first['status']
    assert (first['frame']['sp'],first['frame']['x'][29])==(rows.SP,rows.FP)
    cells=rows.memory(first['blocks'])
    stages=[]

    def step(label,entry,stop):
        if archive_template:
            assert not raw['cmdline']
            out=OUT/'target-v2'
            out.mkdir(parents=True,exist_ok=True)
            return rows.original(raw,cells,entry,stop,out,label,*binding)
        # Never serialize a private AP command or RAM in the row report.
        arg=rows.abi(raw,cells,entry,stop)
        target=rows.group.original(arg,*binding,limit=80000)
        assert not target['status'] and target['stop']==stop,(label,hex(target['stop']))
        assert rows.selection.REGISTER not in target['trace']
        return rows.memory(target['blocks']),target

    def capture(label,guest):
        def read(address,n):
            return rows.cpu.read(cells,address,n)
        image=read(rows.selection.ROWS,1456)+read(rows.selection.CORRECT,1)
        stages.append(dict(label=label,topology=image,words=guest['instructions'],
                           accesses=len(guest['accesses']),
                           visited=int.from_bytes(read(rows.SP+0x60,8),'little'),
                           mask=int.from_bytes(read(rows.SP+0x30,8),'little'),
                           mapping=struct.unpack('<2q',read(rows.FP-0x70,16)),
                           maximum=struct.unpack('<2q',read(rows.FP-0x80,16)),
                           physical=guest['frame']['x'][0] if label.startswith('row-') else None))

    capture('row-00',first)
    # Each next-entry ABI consumes the previous original memory. Never execute
    # a registration or supply a return. A tenth row would fail the tail stop.
    for i in range(1,10):
        label=f'row-{i:02d}' if i<9 else 'exhaustion'
        stop=rows.selection.REGISTER if i<9 else rows.TAIL
        cells,guest=step(label,rows.ROW,stop)
        capture(label,guest)
    cells,tail=step('offsets',rows.TAIL,rows.END)
    offsets=rows.cpu.read(cells,rows.OFFSETS,16)
    assert rows.cpu.read(cells,rows.selection.ROWS,1456)==stages[-1]['topology'][:-1]
    assert cells[rows.selection.CORRECT]==stages[-1]['topology'][-1]
    if after_offsets is not None:
        after_offsets(raw,guest,tail)
    return stages,offsets,tail['instructions'],len(tail['accesses'])


if __name__=='__main__':
    stages,offsets,tail_words,tail_accesses=target_rows(
        saved('raw-input.json.gz'),saved('parse-target.json.gz'),code(),archive_template=True)
    print(OUT,[(s['label'],s['visited'],s['physical']) for s in stages],
          struct.unpack('<2q',offsets),sum(s['words'] for s in stages[1:])+tail_words)
