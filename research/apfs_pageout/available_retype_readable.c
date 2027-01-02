/* Independent named retype / dense metadata / three-level page-table model.
 * Scope: explicit884c8 component ABI, never completed75cc8 boot handoff.
 */
#include <stdint.h>
#include <string.h>
typedef uint64_t u64;
typedef struct {
 void *context;
 int (*read)(void *,u64,void *,u64);
 int (*write)(void *,u64,const void *,u64);
 int (*maintain)(void *,u64,u64); /* rootPA, VA: full ISHST/VAALE1IS/ISH/ISB */
} services;
typedef struct {u64 stop_pc,pages,retyped,pte_writes,maintenance;} result;
typedef struct {services *s;u64 b;result *r;} state;
#define TRY(x) do{int rc_=(x);if(rc_)return rc_;}while(0)
static int rd(state *a,u64 p,unsigned n,u64 *v) {
 uint8_t bytes[8]={0};*v=0;
 TRY(a->s->read(a->s->context,p,bytes,n));
 for(unsigned i=0;i<n;++i)*v|=(u64)bytes[i]<<(8*i);
 return 0;
}
static int wr(state *a,u64 p,unsigned n,u64 v) {
 uint8_t bytes[8];for(unsigned i=0;i<n;++i)bytes[i]=(uint8_t)(v>>(8*i));
 return a->s->write(a->s->context,p,bytes,n);
}
static int equal(state *a,u64 p,u64 q,int *same) {
 for(;;++p,++q){u64 x,y;TRY(rd(a,p,1,&x));TRY(rd(a,q,1,&y));
  if(x!=y||!x){*same=x==y;return 0;}}
}
static int pa_to_va(state *a,u64 pa,u64 *va) {
 u64 count;TRY(rd(a,a->b+0xa5a58,4,&count));
 for(u64 i=0;i<count;++i){u64 row=a->b+0xa5a60+i*24,begin,n,base;
  TRY(rd(a,row,8,&begin));if(pa<begin)continue;
  TRY(rd(a,row+16,4,&n));if(pa>=begin+(n<<14))continue;
  TRY(rd(a,row+8,8,&base));*va=pa-begin+base;return 0;}
 a->r->stop_pc=a->b+0x8d558;return 1;
}
static int leaf_slot(state *a,u64 va,u64 *slot) {
 u64 table;TRY(rd(a,a->b+0x5bb30,8,&table));TRY(pa_to_va(a,table,&table));
 for(u64 level=1;level<=3;++level){u64 shift,mask,pte;
  TRY(rd(a,a->b+0xfc80+level*0x38+16,8,&shift));
  TRY(rd(a,a->b+0xfc80+level*0x38+24,8,&mask));
  *slot=table+((va&mask)>>shift)*8;
  TRY(rd(a,*slot,8,&pte));if(level==3)return 0;
  if((pte&3)!=3){*slot=0;return 0;}
  TRY(pa_to_va(a,pte&UINT64_C(0xfffffffff000),&table));
 }
 return -3;
}
int available_retype_component(services *s,u64 base,u64 name,u64 old_kind,u64 new_kind,result *r) {
 memset(r,0,sizeof(*r));state a={s,base,r};u64 flags,count,chosen=0;
 TRY(rd(&a,base+0xa53f8,8,&flags));
 if(!(flags&0x100)||(flags&0x20000)||!name||new_kind>0x36)return -4;
 TRY(rd(&a,base+0xa5410,4,&count));
 for(u64 i=0;i<count;++i){u64 row=base+0xa5418+i*40,pointer;int same;
  TRY(rd(&a,row,8,&pointer));TRY(equal(&a,name,pointer,&same));if(same)chosen=row;}
 if(!chosen)return -5;
 u64 begin,phys,end,dense,policy;
 TRY(rd(&a,chosen+16,8,&begin));TRY(rd(&a,chosen+32,4,&r->pages));
 TRY(rd(&a,base+0x5bb40,8,&phys));TRY(rd(&a,base+0x5bb48,8,&end));
 if(!r->pages||begin<phys||begin>=end||(r->pages-1)>(end-begin-1)/16384)return -6;
 TRY(rd(&a,base+0x594e0,8,&dense));
 TRY(rd(&a,base+0x5bb50+new_kind*0x38+7,1,&policy));
 if(new_kind!=11||policy>=16)return -7; /* This component's actual call ABI. */
 for(u64 i=0;i<r->pages;++i){u64 pa=begin+(i<<14),row=dense+((pa-phys)>>14)*16,kind;
  TRY(rd(&a,row+2,1,&kind));if(old_kind!=255&&kind!=old_kind)continue;
  TRY(wr(&a,row+2,1,new_kind));++r->retyped;
  u64 va,slot,pte;TRY(pa_to_va(&a,pa,&va));TRY(leaf_slot(&a,va,&slot));
  if(slot){TRY(rd(&a,slot,8,&pte));if((pte&3)==3){
   u64 attrs=((policy<<4)&0xc0)|((policy&3)<<53);
   pte=(pte&UINT64_C(0xff9fffffffffff23))|attrs;
   TRY(wr(&a,slot,8,pte));++r->pte_writes;}}
  if(!s->maintain){r->stop_pc=base+0x87824;return 1;}
  u64 root;TRY(rd(&a,base+0x5bb30,8,&root));TRY(s->maintain(s->context,root,va));++r->maintenance;
 }
 r->stop_pc=0;return 0;
}

/* Independently consume the actual kind11 producer result through XNU's
 * dense-row last-mapping ABI (mode0); no successful output is supplied. */
int available_retype_last_mapping(services *s,u64 kernel,u64 physical,u64 mode,u64 output,u64 *status,u64 *last) {
 result unused={0};state a={s,kernel,&unused};u64 ready,begin,end,dense,kind,row,left,right;
 TRY(rd(&a,kernel+0x7ad6468,1,&ready));if(!ready){*status=1;return 0;}
 if(!output){*status=2;return 0;}
 TRY(rd(&a,kernel+0x7ad6480,8,&begin));TRY(rd(&a,kernel+0x7ad6488,8,&end));
 if(physical<begin||physical>=end)return -8;
 TRY(rd(&a,kernel+0x7ad64a8,8,&dense));row=dense+((physical-begin)>>14)*16;
 TRY(rd(&a,row+2,1,&kind));*status=4;
 if(kind>0x35 || !(UINT64_C(0x003000007901e880)&(UINT64_C(1)<<kind)))return 0;
 TRY(rd(&a,row+8,4,&left));TRY(rd(&a,row+12,4,&right));
 if(mode!=0)return -9;
 *last=(left==0&&right==0);TRY(wr(&a,output,1,*last));*status=0;return 0;
}

typedef struct {u64 stop_pc,address,zone,stats,preemption_before,preemption_after;} map_prefix_result;
/* vm_map_find_space80d6b34 -> actual vm_map_entry_create/zalloc path.
 * This prefix retains the failed real read: NULL zone is not an allocator
 * success. Preemption is already incremented when that read is attempted. */
int available_retype_map_prefix(services *s,u64 kernel,u64 thread,u64 size,map_prefix_result *r) {
 memset(r,0,sizeof(*r));result unused={0};state a={s,kernel,&unused};
 if(!size)return -10;
 TRY(rd(&a,kernel+0xab61b40,8,&r->zone));TRY(rd(&a,kernel+0xab61b48,8,&r->stats));
 TRY(rd(&a,thread+0x1a8,4,&r->preemption_before));
 r->preemption_after=(r->preemption_before+1)&UINT64_C(0xffffffff);
 TRY(wr(&a,thread+0x1a8,4,r->preemption_after));
 r->address=r->zone+0x40;r->stop_pc=kernel+0x8088ee4;
 u64 magazine;int rc=rd(&a,r->address,8,&magazine);
 if(rc)return 1;
 r->stop_pc=kernel+0x8088ee8;return 2;
}
