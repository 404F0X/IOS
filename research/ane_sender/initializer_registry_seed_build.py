"""Build the accepted2146 crypto/copy words only, with the R77 Frame/Env ABI."""
import argparse,json,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'apfs_pageout'))
from zone_random_seed_support import core_words,core_cases

def build(core_directory,output):
    words=core_words(core_directory);cases=core_cases(core_directory)
    assert len(words)==len(cases)==2146
    output.mkdir(parents=True,exist_ok=True)
    receipt=json.loads((core_directory/'source-receipt.json').read_text());functions=[]
    for f in receipt['functions']:
        rows=[r for r in f['words'] if int(r[0],16) in words]
        if rows:functions.append(dict(name=f['name'],entry=rows[0][0],end=hex(int(rows[-1][0],16)+4),words=rows))
    (output/'lifted.inc').write_text('\n'.join(cases)+'\n')
    (output/'source-receipt.json').write_text(json.dumps(dict(functions=functions),indent=2)+'\n')
    (output/'map.h').write_bytes((core_directory/'map.h').read_bytes())
    code=(core_directory/'map.c').read_text().replace('if(s->pc==B+0x8198414||s->pc==B+0xa714c60||s->pc==0x10000)break;','')
    code+='\n_Static_assert(sizeof(r33_state)==800,"R77 Frame800");\n_Static_assert(sizeof(r32_environment)==48,"R77 Env48");\n'
    (output/'map.c').write_text(code)
    r=subprocess.run(['cc','-shared','-fPIC','-O2','-o',str(output/'map.so'),str(output/'map.c')],capture_output=True,text=True,timeout=60)
    assert not r.returncode,r.stderr
    report=dict(status='PASS',core_words=len(words),Frame_bytes=800,Env_bytes=48,VM_RAM_or_tokens_imported=False,
        source=str(core_directory),new_ISA_semantics=0,prior_checks_reexecuted=False)
    (output/'build.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('core-directory','output'):p.add_argument('--'+n,required=True,type=Path)
    build(**vars(p.parse_args()))
