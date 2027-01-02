"""Retain a failed new lookup attempt and resume before its corrected ABI."""
import argparse,gzip,json
from pathlib import Path
import driver_config_boot as m


def recover(output):
    current,_,_=m.load(output/'current.json.gz');checks=json.loads((output/'checks.json').read_text())
    index=None
    for i,row in enumerate(checks['phases']):
        data,_,_=m.load(output/row['checkpoint'])
        if row['stop']==dict(kind='unbound_code',pc=m.B+0x85c0828) and data['result']['frame']['x'][1]==m.B+0x731d410:
            index=i
    assert index is not None
    row=checks['phases'][index];saved,state,frame=m.load(output/row['checkpoint'])
    rejected=checks['phases'][index+1:]
    for row in rejected:
        src=output/row['checkpoint'];src.rename(output/('superseded-no-retain-'+src.name))
    (output/'corrected-lookup-attempt.json').write_text(json.dumps(dict(reason='new first nonempty finite pool hit omitted original native CAS retain; corrected by executing85c0ac0..ae8',
        superseded_new_instructions=sum(r['instructions'] for r in rejected),phases=rejected,resume_checkpoint=saved['label']),indent=2)+'\n')
    extra={k:v for k,v in current.items() if k not in ('LAB','frame','memory','trace','written_ranges','keys')}
    extra['services']=saved['services']
    m.save(output/'current.json.gz',state,frame,**extra)
    checks['phases']=checks['phases'][:index+1];checks['instructions']=sum(r['instructions'] for r in checks['phases']);checks['stop']=saved['result']['stop']
    (output/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    print(json.dumps(dict(resume=hex(frame['pc']),retained_phases=len(checks['phases']),superseded_new_instructions=sum(r['instructions'] for r in rejected)),indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);recover(**vars(p.parse_args()))
