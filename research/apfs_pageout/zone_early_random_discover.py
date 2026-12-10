"""Read-only target bounds, words and static fixups for early random inputs."""
import pathlib,sys,json,os
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'vm_upl_target'))
from inputs import *
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

entries = [int(v, 16) for v in os.environ.get('EARLY_RANDOM_ENTRIES',
    '81383c4,7fc0224,8701d38').split(',')]
rows = []
for entry in entries:
    begin, end = bounds(B+entry)
    words = [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
        for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(read(begin,end-begin),begin)]
    rows.append(dict(entry=hex(begin),end=hex(end),words=words))
(OUT/'discovery.json').write_text(json.dumps(rows,indent=2)+'\n')
for row in rows:
    print(row['entry'],row['end'],len(row['words']))
    for word in row['words'][:90]:print(' '.join(word))
