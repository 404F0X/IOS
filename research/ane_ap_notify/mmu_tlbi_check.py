"""Save finite-domain inputs/Python targets, then compare independent C."""
from __future__ import annotations
import argparse,copy,ctypes as C,json,subprocess
from pathlib import Path
import mmu_tlbi as m

REQUIRED=('source','native','members','issuer','cache_mode','granule','va_bits','regime','security','el2_enabled','TTL','XS','D128')
SCOPES={'ish':1,'sy':2,'ishst':3};ERRORS={0:None,1:'MissingInput',2:'UnsupportedRegime',3:'ValueError'}
U=C.c_uint64
class Profile(C.Structure):
    _fields_=[('present',U),('source',U),('software',U),('member_count',U),('members',U*8),('issuer',U),('mode',U),('granule',U),('va_bits',U),('regime',U),('security',U),('el2',U),('ttl',U),('xs',U),('d128',U)]
class Entry(C.Structure):
    _fields_=[(k,U)for k in ('id','pe','asid','va','size','level','leaf','regime','security')]+[('global_tag',C.c_int64)]
class Access(C.Structure):_fields_=[('id',U),('translation',Entry)]
class Request(C.Structure):
    _fields_=[('sequence',U),('pc',U),('operand',U),('va',U),('removed_count',U),('removed',U*64),('old_count',U),('old',U*64),('complete',U),('completed_by',U),('all_va',U)]
class Barrier(C.Structure):
    _fields_=[('scope',U),('completed_count',U),('completed',U*16),('outstanding_count',U),('outstanding',U*16)]
class Domain(C.Structure):
    _fields_=[('p',Profile),('entry_count',U),('entries',Entry*64),('access_count',U),('accesses',Access*64),
        ('request_count',U),('requests',Request*16),('barrier_count',U),('barriers',Barrier*32),('sync_count',U),('syncs',Barrier*32)]


def write(path,value):path.write_text(json.dumps(value,separators=(',',':'))+'\n',encoding='utf-8')
def read(path):return json.loads(path.read_text(encoding='utf-8'))
def profile(mode='finite_component'):return m.software_profile('explicit isolated finite TLBI component fixture',['PE0','PE1'],'PE0',mode)
def entry(identifier,pe='PE0',asid=0,va=0x200000,size=16384,level=3,leaf=True,regime='EL10',security='NS',**metadata):
    return dict(op='add',identifier=identifier,pe=pe,asid=asid,va=va,size=size,level=level,leaf=leaf,regime=regime,security=security,**metadata)
def issue(va,low=0):return dict(op='issue',operand=(va>>12)|low,pc=0x963cc)
def dsb(scope):return dict(op='dsb',scope=scope)
def begin(identifier,translation):return dict(op='begin',identifier=identifier,translation_id=translation)
def retire(identifier):return dict(op='retire',identifier=identifier)
def vmall():return dict(op='vmall',pc=0x96320)


def identity_inputs():
    cases=[]
    for operation in (issue(0x200000),vmall()):
        cases.append(dict(name='pending_access_identity_'+operation['op'],profile=profile(),actions=[
            entry('old'),begin('same-ID','old'),operation,retire('same-ID'),entry('new'),
            begin('same-ID','new'),dsb('ish'),dict(op='restore'),begin('same-ID','new'),
            issue(0x200000),dsb('sy'),retire('same-ID'),dsb('sy'),dict(op='isb')]))
    return cases


def vmall_inputs():
    return [
        dict(name='VMALL_all_VA_all_ASID_leaf_and_intermediate_domain_filter',profile=profile(),actions=[
            entry('first',va=0,asid=0),entry('far-global',pe='PE1',va=(1<<40)-16384,asid=65535,global_annotation=True),
            entry('block',pe='PE1',va=1<<25,size=1<<25,level=2),
            entry('L1walk',va=1<<36,size=1<<36,level=1,leaf=False),
            entry('L2walk',va=3<<25,size=1<<25,level=2,leaf=False),
            entry('outside-leaf',pe='PE9'),entry('outside-walk',pe='PE9',va=0,size=1<<36,level=1,leaf=False),
            entry('EL2-leaf',regime='EL2'),entry('EL2-walk',regime='EL2',va=0,size=1<<25,level=2,leaf=False),
            entry('secure-leaf',security='S'),entry('secure-walk',security='S',va=0,size=1<<36,level=1,leaf=False),
            begin('outside-live','outside-leaf'),begin('EL2-live','EL2-leaf'),begin('secure-live','secure-leaf'),
            vmall(),dsb('sy'),dict(op='isb')]),
        dict(name='VMALL_old_accesses_across_PE_VA_block_DSB_and_restore',profile=profile(),actions=[
            entry('near',va=0),entry('far',pe='PE1',va=1<<38,asid=55),
            entry('walk',va=0,size=1<<36,level=1,leaf=False),begin('near-old','near'),begin('far-old','far'),
            vmall(),dsb('ish'),dsb('ishst'),dict(op='isb'),dict(op='restore'),retire('near-old'),dsb('sy'),
            retire('far-old'),dsb('ish'),dict(op='isb')]),
        dict(name='VAALE_then_VMALL_distinguishes_last_level_and_all_VA',profile=profile(),actions=[
            entry('selected'),entry('other-VA',va=0x300000),
            entry('middle',va=0,size=1<<25,level=2,leaf=False),
            entry('root',va=0,size=1<<36,level=1,leaf=False),issue(0x200000),vmall(),
            dict(op='restore'),dsb('sy'),dict(op='isb')]),
        dict(name='VMALL_closed_uncached_pending_and_completed_restore',profile=profile('uncached'),actions=[
            vmall(),dsb('ishst'),dict(op='isb'),dict(op='restore'),dsb('sy'),dict(op='restore'),dict(op='isb')])]


def inputs():
    cases=[]
    scope=[entry('asid0'),entry('asid65535',asid=65535),entry('global',pe='PE1',asid=93,global_annotation=True),
        entry('block',pe='PE1',asid=17,va=0,size=1<<25,level=2),entry('otherPE',pe='PE9'),
        entry('otherRegime',regime='EL2'),entry('secure',pe='PE1',security='S'),entry('nextPage',va=0x204000),
        entry('L2walk',va=0,size=1<<25,level=2,leaf=False),entry('L1walk',va=0,size=1<<36,level=1,leaf=False)]
    actions=scope+[begin('old-global','global'),begin('old-block','block'),begin('outside-access','otherPE'),
        issue(0x200000,3),dict(op='isb'),dsb('ishst'),dsb('ish'),retire('old-global'),dsb('sy'),
        dict(op='restore'),retire('old-block'),dsb('ish'),dict(op='isb')]
    cases.append(dict(name='multiPE_allASID_global_L2leaf_and_walkcache',profile=profile(),actions=actions))
    for low in range(4):
        cases.append(dict(name='ignored_low_operand_bits_'+str(low),profile=profile(),actions=[entry('page'),
            entry('block',va=0,size=1<<25,level=2),entry('middle',va=0,size=1<<25,level=2,leaf=False),
            issue(0x200000,low),dsb('sy'),dict(op='isb')]))
    cases.append(dict(name='L2_block_final_page_and_adjacent_block',profile=profile(),actions=[
        entry('A',va=0,size=1<<25,level=2),entry('B',va=1<<25,size=1<<25,level=2),
        entry('last-page',va=(1<<25)-16384),issue((1<<25)-16384,3),dsb('ish'),dict(op='isb')]))
    cases.append(dict(name='multiple_pending_atomic_DSB_and_host_restore',profile=profile(),actions=[
        entry('A',va=0x1000000),entry('B',va=0x1004000),begin('A-active','A'),issue(0x1000000),issue(0x1004000),
        dsb('ish'),dict(op='restore'),retire('A-active'),dsb('ishst'),dict(op='isb'),dsb('sy'),dict(op='restore'),dict(op='isb')]))
    cases.append(dict(name='post_issue_new_translation_not_old_access',profile=profile(),actions=[
        entry('old',va=0x300000),issue(0x300000),entry('new',asid=31,va=0x300000),begin('new-access','new'),
        dsb('ish'),dict(op='isb'),retire('new-access')]))
    cases.append(dict(name='closed_uncached_domain_and_dirty_restore_rejection',profile=profile('uncached'),actions=[
        issue(0x120000,3),dsb('ishst'),dict(op='restore'),dsb('sy'),dict(op='isb'),entry('forbidden'),
        begin('unknown','absent'),dict(op='dirty_restore')]))
    bad=[entry('v',va=0x100000),entry('v',size=4096),begin('unknown','absent'),entry(''),entry(0),begin('','v'),begin(0,'v'),
        entry('walk',va=0,size=1<<25,level=2,leaf=False),begin('walk-access','walk'),
        begin('active','v'),begin('active','v'),retire('absent'),entry('bad-asid',asid=-1),entry('large-asid',asid=65536),
        entry('unaligned',va=0x200001),entry('bad-size',size=4096),entry('bad-level',level=2),
        entry('L1-leaf',va=0,size=1<<36,level=1),entry('outsideVA',va=1<<40),
        dict(op='issue',operand=-1,pc=0x963cc),dict(op='issue',operand=1<<44,pc=0x963cc),
        dict(op='issue',operand=1<<28,pc=0x963cc),dsb('nsh'),issue(0x100000),begin('removed','v'),
        dsb('ish'),retire('active'),dsb('ish'),dict(op='isb')]
    cases.append(dict(name='negative_actions_preserve_state',profile=profile(),actions=bad))
    alterations=[('no-source',{'source':''}),('native',{'native':True}),('no-members',{'members':[]}),
        ('duplicate-members',{'members':['PE0','PE0']}),('outside-issuer',{'issuer':'PE9'}),('bad-mode',{'cache_mode':'implicit'}),
        ('numeric-members',{'members':[0,1],'issuer':0}),('empty-member',{'members':['PE0','']}),
        ('4KiB',{'granule':4096}),('48bit',{'va_bits':48}),('EL2-regime',{'regime':'EL2'}),('secure-profile',{'security':'S'}),
        ('EL2',{'el2_enabled':True}),('TTL',{'TTL':True}),('XS',{'XS':True}),('D128',{'D128':True})]
    for name,change in alterations:
        p=profile();p.update(change);cases.append(dict(name='negative-profile-'+name,profile=p,actions=[]))
    p=profile();del p['granule'];cases.append(dict(name='missing-profile-field',profile=p,actions=[]))
    return cases


def dirty_entry():return {k:v for k,v in entry('dirty').items()if k!='op'}|{'id':'dirty'}


def python_targets(cases):
    results=[]
    for case in cases:
        try:d=m.Domain(case['profile'])
        except (m.MissingInput,m.UnsupportedRegime,ValueError)as exc:
            results.append(dict(name=case['name'],init_error=type(exc).__name__,steps=[]));continue
        steps=[]
        for action in case['actions']:
            result=None;error=None;op=action['op']
            try:
                if op=='add':
                    kwargs={k:v for k,v in action.items()if k not in ('op','global_annotation')};d.add_entry(**kwargs)
                    if 'global_annotation'in action:
                        state=d.state();state['entries'][-1]['global']=action['global_annotation'];d=m.Domain.restore(state)
                elif op=='begin':d.begin_access(action['identifier'],action['translation_id'])
                elif op=='retire':d.retire_access(action['identifier'])
                elif op=='issue':result=d.vaale1is(action['operand'],action['pc'])
                elif op=='vmall':result=d.vmalle1is(action['pc'])
                elif op=='dsb':result=d.dsb(action['scope'])
                elif op=='isb':result=d.isb()
                elif op=='restore':
                    encoded=json.loads(json.dumps(d.state()));d=m.Domain.restore(encoded)
                    encoded['profile']['members'].append(999);assert 999 not in d.profile['members']
                elif op=='dirty_restore':
                    state=d.state();e=dirty_entry();e.pop('identifier');state['entries']=[e];d=m.Domain.restore(state)
                else:raise AssertionError(op)
            except (m.MissingInput,m.UnsupportedRegime,ValueError)as exc:error=type(exc).__name__
            steps.append(dict(action=action,result=result,error=error,state=d.state()))
        results.append(dict(name=case['name'],init_error=None,steps=steps))
    return results


class CModel:
    def __init__(self,lib,p):self.lib=lib;self.profile=p;self.domain=Domain();self.entries={};self.accesses={};self.pes={}
    def peid(self,name):
        if not isinstance(name,str)or not name:return 0
        if name not in self.pes:self.pes[name]=len(self.pes)+1
        return self.pes[name]
    def identifier(self,name,kind):
        if not isinstance(name,str)or not name:return 0
        table=self.entries if kind=='entry'else self.accesses
        if name not in table:table[name]=len(table)+1
        return table[name]
    def name(self,number,kind):return next(k for k,v in(self.entries if kind=='entry'else self.accesses).items()if v==number)
    def cp(self):
        p=self.profile;out=Profile();out.present=sum(1<<j for j,k in enumerate(REQUIRED)if k in p)
        out.source=bool(p.get('source'));out.software=p.get('native')is False;members=p.get('members',[]);out.member_count=len(members)
        for j,v in enumerate(members[:8]):out.members[j]=self.peid(v)
        out.issuer=self.peid(p.get('issuer'));out.mode={'uncached':0,'finite_component':1}.get(p.get('cache_mode'),9)
        out.granule=p.get('granule',0);out.va_bits=p.get('va_bits',0);out.regime=p.get('regime')!='EL10';out.security=p.get('security')!='NS'
        for field,key in [('el2','el2_enabled'),('ttl','TTL'),('xs','XS'),('d128','D128')]:setattr(out,field,bool(p.get(key)))
        return out
    def ce(self,a):
        e=Entry();e.id=self.identifier(a.get('identifier',a.get('id')),'entry')
        e.pe=self.peid(a['pe'])
        for k in ('asid','va','size','level'):setattr(e,k,a[k])
        e.leaf=bool(a['leaf']);e.regime=a['regime']!='EL10';e.security=a['security']!='NS';e.global_tag=int(a['global_annotation'])if 'global_annotation'in a else -1
        return e
    def pe(self,e):
        result=dict(id=self.name(e.id,'entry'),pe=next(k for k,v in self.pes.items()if v==e.pe),asid=e.asid,va=e.va,size=e.size,level=e.level,leaf=bool(e.leaf),
            regime='EL10'if e.regime==0 else'EL2',security='NS'if e.security==0 else'S')
        if e.global_tag>=0:result['global']=bool(e.global_tag)
        return result
    def pr(self,r):
        result=dict(sequence=r.sequence,pc=r.pc,operand=r.operand,va=r.va,extent=16384,members=list(self.profile['members']),
            all_ASID=True,last_level=True,regime='EL10',security='NS',removed=[self.name(i,'entry')for i in r.removed[:r.removed_count]],
            old_accesses=[self.name(i,'access')for i in r.old[:r.old_count]],status='complete'if r.complete else'pending')
        if r.all_va:result.update(operand=None,va=None,extent=None,all_VA=True,last_level=False)
        if r.complete:result['completed_by']={1:'ish',2:'sy'}[r.completed_by]
        return result
    def pb(self,b,sync=False):
        result=dict(completed=list(b.completed[:b.completed_count]),outstanding=list(b.outstanding[:b.outstanding_count]))
        if not sync:result['scope']={1:'ish',2:'sy',3:'ishst'}[b.scope]
        return result
    def state(self):
        d=self.domain
        assert(d.p.granule,d.p.va_bits,d.p.member_count)==(16384,40,len(self.profile['members']))
        assert list(d.p.members[:d.p.member_count])==[self.peid(v)for v in self.profile['members']]
        return dict(profile=copy.deepcopy(self.profile),entries=[self.pe(e)for e in d.entries[:d.entry_count]],
            accesses={self.name(a.id,'access'):self.pe(a.translation)for a in d.accesses[:d.access_count]},
            requests=[self.pr(r)for r in d.requests[:d.request_count]],barriers=[self.pb(b)for b in d.barriers[:d.barrier_count]],
            instruction_syncs=[self.pb(b,True)for b in d.syncs[:d.sync_count]])
    def init(self):return self.lib.tlbi_init(C.byref(self.domain),C.byref(self.cp()))
    def action(self,a):
        op=a['op'];d=self.domain;result=None
        if op=='add':status=self.lib.tlbi_add(C.byref(d),C.byref(self.ce(a)))
        elif op=='begin':status=self.lib.tlbi_begin(C.byref(d),self.identifier(a['identifier'],'access'),self.identifier(a['translation_id'],'entry'))
        elif op=='retire':status=self.lib.tlbi_retire(C.byref(d),self.identifier(a['identifier'],'access'))
        elif op=='issue':
            status=self.lib.tlbi_issue(C.byref(d),a['operand']&((1<<64)-1),a['pc'])
            if not status:result=self.pr(d.requests[d.request_count-1])
        elif op=='vmall':
            status=self.lib.tlbi_vmall(C.byref(d),a['pc'])
            if not status:result=self.pr(d.requests[d.request_count-1])
        elif op=='dsb':
            status=self.lib.tlbi_dsb(C.byref(d),SCOPES.get(a['scope'],99))
            if not status:result=self.pb(d.barriers[d.barrier_count-1])
        elif op=='isb':
            status=self.lib.tlbi_isb(C.byref(d))
            if not status:result=self.pb(d.syncs[d.sync_count-1],True)
        elif op in ('restore','dirty_restore'):
            clone=Domain();source=Domain.from_buffer_copy(d)
            if op=='dirty_restore':source.entry_count=1;source.entries[0]=self.ce(dirty_entry())
            status=self.lib.tlbi_restore(C.byref(clone),C.byref(source))
            if not status:self.domain=clone
        else:raise AssertionError(op)
        return result,ERRORS[status]


def check(args):
    if args.only_identity:args.output=args.output/'identity'
    elif args.only_vmall:args.output=args.output/'vmall'
    args.output.mkdir(parents=True,exist_ok=True);input_path=args.output/'inputs.json';target_path=args.output/'python-targets.json'
    if input_path.exists():cases=read(input_path)
    else:
        cases=identity_inputs()if args.only_identity else vmall_inputs()if args.only_vmall else inputs();write(input_path,cases)
        write(args.output/'experiment.json',dict(hypothesis='pending TLBI access identities cannot alias newly begun accesses; reuse becomes valid after completion'if args.only_identity else'independent C predicts VMALLE1IS all-VA eviction including intermediate entries, domain filtering and old-access retirement'if args.only_vmall else'independent finite-domain C predicts issue-time leaf eviction, old-access completion and host restoration',
            scope='explicit isolated software fixtures; no runtime Bus or firmware guest',expected='complete state/result/error comparison after every action',target_first=True))
    if target_path.exists():targets=read(target_path)
    else:targets=python_targets(cases);write(target_path,targets)
    assert len(cases)==len(targets)
    # C is built/evaluated only after the inputs and complete Python targets.
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(__file__).with_name('mmu_tlbi.c')),'-o',str(args.output/'reference.so')]
    built=subprocess.run(command,text=True,capture_output=True);(args.output/'build-reference.log').write_text(built.stdout+built.stderr)
    assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()));P=C.c_void_p
    for name,tail in [('init',[P]),('restore',[P]),('add',[P]),('begin',[U,U]),('retire',[U]),('issue',[U,U]),('vmall',[U]),('dsb',[U]),('isb',[])]:
        fn=getattr(lib,'tlbi_'+name);fn.argtypes=[P]+tail;fn.restype=C.c_int
    comparisons=0;errors=0;restores=0;states=[]
    for case,target in zip(cases,targets):
        assert case['name']==target['name']
        c=CModel(lib,case['profile']);init=ERRORS[c.init()];assert init==target['init_error'],(case['name'],'init',init,target['init_error'])
        if init:errors+=1;continue
        assert len(case['actions'])==len(target['steps'])
        for index,(action,expected)in enumerate(zip(case['actions'],target['steps'])):
            result,error=c.action(action);state=c.state()
            assert(result,error,state)==(expected['result'],expected['error'],expected['state']),(case['name'],index,action,'independent C mismatch',result,error,state,expected)
            comparisons+=1;errors+=bool(error);restores+=action['op']=='restore'and not error
        states.append(dict(name=case['name'],state=c.state()))
    write(args.output/'C-final-states.json',states)
    report=dict(status='PASS_INDEPENDENT_FINITE_TLBI_DOMAIN',cases=len(cases),per_action_complete_state_comparisons=comparisons,
        expected_negative_inputs_or_blocked_barriers=errors,host_restores=restores,input_target_saved_before_C=True,
        scope='explicit finite_component fixtures and isolated uncached domain; no runtime imported state',
        coverage=['multiPE IS membership','outside PE/regime/security retained','all ASID and global annotation',
            '16KiB low operand bits1:0 ignored','L2 block and L3 page final leaves','L1/L2 intermediate walk cache retained',
            'issue removes entries immediately while pending','old access retirement blocks atomic DSB completion','ISHST never completes',
            'ISH and SY complete eligible requests','ISB records completed/pending sequences','pending/completed host restore','negative profiles/actions'],
        guest_instructions=0,Unicorn_TLB_results_claimed=False,C_command=command)
    if args.only_vmall:
        report.update(status='PASS_INDEPENDENT_VMALL_DOMAIN',old_VAALE_cases_replayed=0,
            coverage=['all VA including lowest and highest low40 pages','all ASID and global annotation',
                'L2 block/L3 page and L1/L2 intermediate eviction','outside IS/regime/security entries and accesses retained',
                'old accesses on multiple PEs/VAs block ISH and SY','ISHST retains pending requests','pending/completed host restore',
                'VAALE followed by VMALL has distinct scope','closed uncached component'])
    if args.only_identity:
        report.update(status='PASS_PENDING_TLBI_ACCESS_IDENTITIES',old_component_cases_replayed=0,
            coverage=['retired ID rejected while pending request references it','pending request completes after old access retirement',
                'same ID may be reused after completion','new request waits for its own live access','host restore'])
    write(args.output/'checks.json',report);experiment=read(args.output/'experiment.json');experiment['result']=report;write(args.output/'experiment.json',experiment)
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../ane-mmu-tlbi-component'))
    group=p.add_mutually_exclusive_group();group.add_argument('--only-vmall',action='store_true');group.add_argument('--only-identity',action='store_true');check(p.parse_args())
