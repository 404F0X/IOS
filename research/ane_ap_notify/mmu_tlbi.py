"""EL1&0 VA/all-ASID/last-level invalidation in an explicit software domain.

The retained runtime uses an uncached, closed single-PE domain. Finite cached
entries and in-flight accesses are independent component inputs only.
"""
from __future__ import annotations
import copy


class MissingInput(KeyError):pass
class UnsupportedRegime(ValueError):pass


def software_profile(source,members,issuer,cache_mode):
    return dict(source=source,native=False,members=list(members),issuer=issuer,
        cache_mode=cache_mode,granule=16384,va_bits=40,regime='EL10',security='NS',
        el2_enabled=False,TTL=False,XS=False,D128=False)


class Domain:
    def __init__(self,profile):
        required=('source','native','members','issuer','cache_mode','granule','va_bits',
                  'regime','security','el2_enabled','TTL','XS','D128')
        if any(k not in profile for k in required):raise MissingInput('explicit TLBI domain profile required')
        members=profile['members']
        if not profile['source']or profile['native']is not False:raise UnsupportedRegime('explicit software domain required')
        if not members or any(not isinstance(p,str)or not p for p in members)or len(set(members))!=len(members)or profile['issuer']not in members:
            raise UnsupportedRegime('declared issuer and unique Inner Shareable members required')
        if (profile['granule'],profile['va_bits'],profile['regime'],profile['security'])!=(16384,40,'EL10','NS'):
            raise UnsupportedRegime('only 16KiB, low40 VA, EL1&0 Non-secure supported')
        if any(profile[k]for k in ('el2_enabled','TTL','XS','D128')):
            raise UnsupportedRegime('EL2/TTL/XS/D128 requires separate semantics')
        if profile['cache_mode']not in ('uncached','finite_component'):
            raise UnsupportedRegime('translation cache behavior must be explicit')
        self.profile=copy.deepcopy(profile);self.entries=[];self.accesses={};self.requests=[]
        self.barriers=[];self.instruction_syncs=[]

    def state(self):
        return copy.deepcopy(dict(profile=self.profile,entries=self.entries,accesses=self.accesses,
            requests=self.requests,barriers=self.barriers,instruction_syncs=self.instruction_syncs))

    @classmethod
    def restore(cls,state):
        domain=cls(state['profile'])
        for name in ('entries','accesses','requests','barriers','instruction_syncs'):
            setattr(domain,name,copy.deepcopy(state[name]))
        if domain.profile['cache_mode']=='uncached'and(domain.entries or domain.accesses):
            raise UnsupportedRegime('uncached synchronous backend cannot contain hidden translations/accesses')
        return domain

    def add_entry(self,identifier,pe,asid,va,size,level,leaf=True,regime='EL10',security='NS'):
        if self.profile['cache_mode']!='finite_component':raise UnsupportedRegime('runtime backend does not cache translations')
        if not isinstance(identifier,str)or not identifier:raise ValueError('nonempty stable string translation ID required')
        if any(r['id']==identifier for r in self.entries):raise ValueError('duplicate translation ID')
        if not 0<=asid<65536 or size not in (1<<14,1<<25,1<<36)or va%size or not 0<=va<va+size<=1<<40:
            raise UnsupportedRegime('unsupported translation geometry')
        if level not in (1,2,3)or size!=1<<(36,25,14)[level-1]:raise UnsupportedRegime('level/extent mismatch')
        if leaf and level==1:raise UnsupportedRegime('L1 block not modeled')
        self.entries.append(dict(id=identifier,pe=pe,asid=asid,va=va,size=size,level=level,
            leaf=bool(leaf),regime=regime,security=security))

    def begin_access(self,identifier,translation_id):
        if not isinstance(identifier,str)or not identifier:raise ValueError('nonempty stable string access ID required')
        if identifier in self.accesses:raise ValueError('duplicate access ID')
        if any(r['status']=='pending'and identifier in r['old_accesses']for r in self.requests):
            raise ValueError('access ID still referenced by a pending TLBI; use a new identity')
        entry=next((r for r in self.entries if r['id']==translation_id),None)
        if entry is None or not entry['leaf']:raise MissingInput('in-flight access requires its finite leaf translation')
        self.accesses[identifier]=copy.deepcopy(entry)

    def retire_access(self,identifier):
        if identifier not in self.accesses:raise MissingInput('unknown in-flight access')
        del self.accesses[identifier]

    def _matches(self,entry,va):
        return (entry['pe']in self.profile['members']and entry['leaf']and
            entry['regime']==self.profile['regime']and entry['security']==self.profile['security']and
            entry['va']<=va<entry['va']+entry['size'])

    def vaale1is(self,operand,pc):
        # TTL/reserved high bits are zero in this bounded implementation.
        # For 16KiB granules operand bits1:0 are architecturally ignored.
        if not 0<=operand<1<<44:raise UnsupportedRegime('TTL/high operand bits unsupported')
        va=(operand<<12)&~(self.profile['granule']-1)
        if va>=1<<self.profile['va_bits']:raise UnsupportedRegime('TLBI VA outside declared low40 regime')
        if self.profile['cache_mode']=='uncached'and(self.entries or self.accesses):
            raise UnsupportedRegime('uncached backend has unexpected hidden translation state')
        removed=[e['id']for e in self.entries if self._matches(e,va)]
        waiting=[key for key,e in self.accesses.items()if self._matches(e,va)]
        request=dict(sequence=len(self.requests)+1,pc=pc,operand=operand,va=va,
            extent=self.profile['granule'],members=list(self.profile['members']),all_ASID=True,
            last_level=True,regime='EL10',security='NS',removed=removed,old_accesses=waiting,status='pending')
        self.entries=[e for e in self.entries if e['id']not in removed]
        self.requests.append(request)
        return copy.deepcopy(request)

    def dsb(self,scope):
        if scope not in ('ish','sy','ishst'):raise UnsupportedRegime('DSB scope not modeled')
        pending=[r for r in self.requests if r['status']=='pending']
        if scope=='ishst':
            result=dict(scope=scope,completed=[],outstanding=[r['sequence']for r in pending])
        else:
            active=sorted({key for r in pending for key in r['old_accesses']if key in self.accesses})
            if active:raise MissingInput(('old translated accesses still in flight',active))
            for request in pending:request.update(status='complete',completed_by=scope)
            result=dict(scope=scope,completed=[r['sequence']for r in pending],outstanding=[])
        self.barriers.append(result)
        return copy.deepcopy(result)

    def vmalle1is(self,pc):
        """Invalidate every EL1&0 S1 entry, including cached walk entries."""
        if self.profile['cache_mode']=='uncached'and(self.entries or self.accesses):
            raise UnsupportedRegime('uncached backend has unexpected hidden translation state')
        def applies(entry):
            return(entry['pe']in self.profile['members']and
                entry['regime']==self.profile['regime']and entry['security']==self.profile['security'])
        removed=[e['id']for e in self.entries if applies(e)]
        waiting=[key for key,e in self.accesses.items()if applies(e)]
        request=dict(sequence=len(self.requests)+1,pc=pc,operand=None,va=None,extent=None,
            members=list(self.profile['members']),all_ASID=True,all_VA=True,last_level=False,
            regime='EL10',security='NS',removed=removed,old_accesses=waiting,status='pending')
        self.entries=[e for e in self.entries if e['id']not in removed]
        self.requests.append(request)
        return copy.deepcopy(request)

    def isb(self):
        result=dict(completed=[r['sequence']for r in self.requests if r['status']=='complete'],
            outstanding=[r['sequence']for r in self.requests if r['status']=='pending'])
        self.instruction_syncs.append(result)
        return copy.deepcopy(result)
