/* Independent bounded finite-domain VAALE1IS/barrier model.
 * Software component only: no hardware cache or guest state is imported. */
#include <stdint.h>
#include <string.h>
typedef uint64_t U;
enum {OK=0,MISSING=1,UNSUPPORTED=2,VALUE=3};
enum {MAX_PE=8,MAX_E=64,MAX_A=64,MAX_R=16,MAX_B=32};
typedef struct {
    U present,source,software,member_count,members[MAX_PE],issuer,mode,granule,va_bits;
    U regime,security,el2,ttl,xs,d128;
} profile;
typedef struct {U id,pe,asid,va,size,level,leaf,regime,security;int64_t global_tag;} entry;
typedef struct {U id;entry translation;} access;
typedef struct {
    U sequence,pc,operand,va,removed_count,removed[MAX_E],old_count,old[MAX_A],complete,completed_by,all_va;
} request;
typedef struct {U scope,completed_count,completed[MAX_R],outstanding_count,outstanding[MAX_R];} barrier;
typedef struct {
    profile p;U entry_count;entry entries[MAX_E];U access_count;access accesses[MAX_A];
    U request_count;request requests[MAX_R];U barrier_count;barrier barriers[MAX_B];U sync_count;barrier syncs[MAX_B];
} domain;

static int valid(const profile*p){
    if(p->present!=8191)return MISSING;
    if(!p->source || !p->software || !p->member_count || p->member_count>MAX_PE)return UNSUPPORTED;
    int issuer=0;
    for(U j=0;j<p->member_count;j++){
        /* Zero encodes a missing/non-string/empty component PE token. */
        if(!p->members[j])return UNSUPPORTED;
        issuer|=p->members[j]==p->issuer;
        for(U k=0;k<j;k++)if(p->members[j]==p->members[k])return UNSUPPORTED;
    }
    if(!issuer || p->granule!=16384 || p->va_bits!=40 || p->regime || p->security ||
       p->el2 || p->ttl || p->xs || p->d128 || p->mode>1)return UNSUPPORTED;
    return OK;
}
int tlbi_init(domain*d,const profile*p){int error=valid(p);if(error)return error;memset(d,0,sizeof(*d));d->p=*p;return OK;}
int tlbi_restore(domain*d,const domain*input){
    int error=valid(&input->p);if(error)return error;
    if(input->p.mode==0 && (input->entry_count || input->access_count))return UNSUPPORTED;
    *d=*input;return OK;
}
int tlbi_add(domain*d,const entry*e){
    if(d->p.mode!=1)return UNSUPPORTED;
    if(!e->id)return VALUE;
    for(U j=0;j<d->entry_count;j++)if(d->entries[j].id==e->id)return VALUE;
    if(e->asid>=65536 || (e->size!=16384 && e->size!=(UINT64_C(1)<<25) && e->size!=(UINT64_C(1)<<36)))return UNSUPPORTED;
    if(e->va%e->size || e->va>=(UINT64_C(1)<<40) || e->size>(UINT64_C(1)<<40)-e->va)return UNSUPPORTED;
    if(e->level<1 || e->level>3)return UNSUPPORTED;
    const unsigned shifts[3]={36,25,14};
    if(e->size!=(UINT64_C(1)<<shifts[e->level-1]) || (e->leaf && e->level==1))return UNSUPPORTED;
    if(d->entry_count==MAX_E)return UNSUPPORTED;
    d->entries[d->entry_count++]=*e;return OK;
}
int tlbi_begin(domain*d,U id,U translation){
    if(!id)return VALUE;
    for(U j=0;j<d->access_count;j++)if(d->accesses[j].id==id)return VALUE;
    for(U j=0;j<d->request_count;j++)if(!d->requests[j].complete)
        for(U k=0;k<d->requests[j].old_count;k++)if(d->requests[j].old[k]==id)return VALUE;
    for(U j=0;j<d->entry_count;j++)if(d->entries[j].id==translation && d->entries[j].leaf){
        if(d->access_count==MAX_A)return UNSUPPORTED;
        d->accesses[d->access_count++]=(access){id,d->entries[j]};return OK;
    }
    return MISSING;
}
int tlbi_retire(domain*d,U id){
    for(U j=0;j<d->access_count;j++)if(d->accesses[j].id==id){
        memmove(d->accesses+j,d->accesses+j+1,(size_t)(d->access_count-j-1)*sizeof(access));--d->access_count;return OK;
    }
    return MISSING;
}
static int matches(const domain*d,const entry*e,U va){
    int member=0;for(U j=0;j<d->p.member_count;j++)member|=e->pe==d->p.members[j];
    /* Neither ASID nor the global annotation participates in VAALE1IS. */
    return member && e->leaf && e->regime==d->p.regime && e->security==d->p.security &&
        e->va<=va && va-e->va<e->size;
}
int tlbi_issue(domain*d,U operand,U pc){
    if(operand>=(UINT64_C(1)<<44))return UNSUPPORTED;
    /* Operand is a 4KiB-unit VA; the low two bits are ignored for 16KiB. */
    const U va=(operand&~UINT64_C(3))<<12;
    if(va>=(UINT64_C(1)<<40))return UNSUPPORTED;
    if(!d->p.mode && (d->entry_count || d->access_count))return UNSUPPORTED;
    if(d->request_count==MAX_R)return UNSUPPORTED;
    request*r=&d->requests[d->request_count];memset(r,0,sizeof(*r));
    r->sequence=d->request_count+1;r->pc=pc;r->operand=operand;r->va=va;
    U kept=0;
    for(U j=0;j<d->entry_count;j++){
        if(matches(d,&d->entries[j],va))r->removed[r->removed_count++]=d->entries[j].id;
        else d->entries[kept++]=d->entries[j];
    }
    d->entry_count=kept;
    for(U j=0;j<d->access_count;j++)if(matches(d,&d->accesses[j].translation,va))r->old[r->old_count++]=d->accesses[j].id;
    ++d->request_count;return OK;
}
static int applies_all_va(const domain*d,const entry*e){
    int member=0;for(U j=0;j<d->p.member_count;j++)member|=e->pe==d->p.members[j];
    /* VMALLE1IS includes intermediate walk entries as well as every leaf. */
    return member && e->regime==d->p.regime && e->security==d->p.security;
}
int tlbi_vmall(domain*d,U pc){
    if(!d->p.mode && (d->entry_count || d->access_count))return UNSUPPORTED;
    if(d->request_count==MAX_R)return UNSUPPORTED;
    request*r=&d->requests[d->request_count];memset(r,0,sizeof(*r));
    r->sequence=d->request_count+1;r->pc=pc;r->all_va=1;
    U kept=0;
    for(U j=0;j<d->entry_count;j++){
        if(applies_all_va(d,&d->entries[j]))r->removed[r->removed_count++]=d->entries[j].id;
        else d->entries[kept++]=d->entries[j];
    }
    d->entry_count=kept;
    for(U j=0;j<d->access_count;j++)if(applies_all_va(d,&d->accesses[j].translation))r->old[r->old_count++]=d->accesses[j].id;
    ++d->request_count;return OK;
}
int tlbi_dsb(domain*d,U scope){
    if(scope<1 || scope>3 || d->barrier_count==MAX_B)return UNSUPPORTED;
    if(scope!=3){
        /* First inspect every dependency: a blocked barrier completes none. */
        for(U j=0;j<d->request_count;j++)if(!d->requests[j].complete)
            for(U k=0;k<d->requests[j].old_count;k++)
                for(U a=0;a<d->access_count;a++)if(d->accesses[a].id==d->requests[j].old[k])return MISSING;
    }
    barrier*b=&d->barriers[d->barrier_count++];memset(b,0,sizeof(*b));b->scope=scope;
    for(U j=0;j<d->request_count;j++)if(!d->requests[j].complete){
        if(scope==3)b->outstanding[b->outstanding_count++]=d->requests[j].sequence;
        else{
            d->requests[j].complete=1;d->requests[j].completed_by=scope;
            b->completed[b->completed_count++]=d->requests[j].sequence;
        }
    }
    return OK;
}
int tlbi_isb(domain*d){
    if(d->sync_count==MAX_B)return UNSUPPORTED;
    barrier*b=&d->syncs[d->sync_count++];memset(b,0,sizeof(*b));
    for(U j=0;j<d->request_count;j++){
        if(d->requests[j].complete)b->completed[b->completed_count++]=d->requests[j].sequence;
        else b->outstanding[b->outstanding_count++]=d->requests[j].sequence;
    }
    return OK;
}
