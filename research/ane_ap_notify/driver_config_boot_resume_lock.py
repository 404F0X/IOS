"""Preserve the new mismatched native-unlock attempt before correcting code admission."""
import argparse,json
from pathlib import Path
import driver_config_boot as m


def recover(output):
    current,_,_=m.load(output/'current.json.gz')
    checks=json.loads((output/'checks.json').read_text());index=196
    assert checks['phases'][index]['stop']==dict(kind='system_register',pc=m.B+0x802dc28,operand='x20, tpidr_el1')
    rejected=checks['phases'][index+1:];assert len(rejected)==1 and rejected[0]['instructions']==254
    saved,state,frame=m.load(output/checks['phases'][index]['checkpoint'])
    for row in rejected:
        src=output/row['checkpoint'];src.rename(output/('superseded-native-unlock-'+src.name))
    (output/'corrected-lock-attempt.json').write_text(json.dumps(dict(reason='restore re-admitted ancestor native rwlock probe; detached acquire ABI must pair with detached unlock ABI',
        superseded_new_instructions=sum(r['instructions'] for r in rejected),phases=rejected),indent=2)+'\n')
    extra={k:v for k,v in current.items() if k not in ('LAB','frame','memory','trace','written_ranges','keys')}
    extra['services']=saved['services'];m.save(output/'current.json.gz',state,frame,**extra)
    checks['phases']=checks['phases'][:index+1];checks['instructions']=sum(r['instructions'] for r in checks['phases']);checks['stop']=saved['result']['stop']
    (output/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    print(json.dumps(dict(retained_phases=len(checks['phases']),superseded_new_instructions=254,resume=hex(frame['pc'])),indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);recover(**vars(p.parse_args()))
