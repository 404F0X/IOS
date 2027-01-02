/* Independent Mach-O scans corresponding to arm_init_sptm.c:1617..1688.
 * PC tables bind the inlined queries to this target; the loop itself walks
 * caller-supplied load commands and calls the independently restored helpers.
 */
#include "arm_vm_layout.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(o) (UINT64_C(0xfffffe0000000000)+(U)(o))
typedef struct {const mapper_bus*b;arm_vm_layout_result*r;U sp;
 unsigned profile;service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} S;
static void stop(S*s,unsigned st,U pc,U a,U n){s->r->status=st;s->r->stop=pc;s->r->missing=a;s->r->width=n;longjmp(s->escape,1);}
static U get(S*s,U pc,U a,unsigned n){U v=0;if(!s->b||!s->b->read||!s->b->read(s->b->opaque,pc,a,n,&v))stop(s,1,pc,a,n);s->r->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);}
static void put(S*s,U pc,U a,U v){if(!s->b||!s->b->write||!s->b->write(s->b->opaque,pc,a,8,v))stop(s,2,pc,a,8);s->r->writes++;}
static U leaf(S*s,U pc,U entry,U a,U b,U c){
 U x[31]={a,b,c};x[30]=pc+4;macho_query_result q;
 vm_macho_query_reference(s->b,entry,x,s->sp,pc+4,s->profile,s->invoke,s->opaque,&q);
 s->r->reads+=q.reads;s->r->writes+=q.writes;s->r->actions+=q.actions;
 if(q.status||!q.returned){s->r->pending=q.pending;stop(s,q.status?q.status:4,q.stop,q.missing,q.width);}
 return q.value;
}
#include "arm_vm_layout_queries.h"
typedef struct {U base,size;} Range;
static Range segment(S*s,const Query*q,U header,U*count){
 U at=header+32,base=0;
 for(U i=0;i<*count;i++){
  U type=get(s,K(q->type),at,4);
  if(type==0x19){
   U cmp=leaf(s,K(q->call),K(0x7fc6950),at+8,K(q->name),16);
   if(!(uint32_t)cmp){
    base=get(s,K(q->ldp),at+0x18,8);U size=get(s,K(q->ldp),at+0x20,8);
    put(s,K(q->size_store),K(q->size_var),size);s->r->segments_found++;
    if(q->found_count)*count=get(s,K(q->found_count),header+0x10,4);
    put(s,K(q->base_store),K(q->base_var),base);return(Range){base,size};
   }
   *count=get(s,K(q->reload),header+0x10,4);
  }
  at+=get(s,K(q->step),at+4,4);
 }
 put(s,K(q->zero_store),K(q->size_var),0);put(s,K(q->base_store),K(q->base_var),0);
 return(Range){0,0};
}
static void section(S*s,U call,U segment_name,U section_name,U ldp,U yes,U no,U store,U sizevar,U basevar){
 U p=leaf(s,K(call),K(0x85cf034),K(0x700c000),K(segment_name),K(section_name)),base=0;
 if(p){base=get(s,K(ldp),p+0x20,8);U n=get(s,K(ldp),p+0x28,8);put(s,K(yes),K(sizevar),n);s->r->sections_found++;}
 else put(s,K(no),K(sizevar),0);
 put(s,K(store),K(basevar),base);
}
static void fileset(S*s,U header){
 U n=get(s,K(0x8150954),header+0x10,4);
 Range text_range=segment(s,&arm_fileset_queries[0],header,&n);
 U last=get(s,K(0x81509dc),K(0x79d9188),8),last_size=get(s,K(0x81509e4),K(0x79d9180),8);
 U start=last+last_size;
 put(s,K(0x81509f4),K(0x79d9120),start);
 put(s,K(0x81509fc),K(0x79d90d8),text_range.size+text_range.base-start);
 Range dc=segment(s,&arm_fileset_queries[1],header,&n);
 last=get(s,K(0x8150a80),K(0x79d9198),8);last_size=get(s,K(0x8150a88),K(0x79d9190),8);start=last+last_size;
 put(s,K(0x8150a98),K(0x79d9118),start);put(s,K(0x8150aa0),K(0x79d90d0),dc.size+dc.base-start);
 Range dr=segment(s,&arm_fileset_queries[2],header,&n);
 U prelink=get(s,K(0x8150b28),K(0x79d9178),8);put(s,K(0x8150b38),K(0x79d9170),dr.size+dr.base-prelink);
 (void)segment(s,&arm_fileset_queries[3],header,&n);(void)segment(s,&arm_fileset_queries[4],header,&n);(void)segment(s,&arm_fileset_queries[5],header,&n);
}
static void publish_layout(S*s){
 U text=get(s,K(0x8150cb0),K(0x79d9010),8),size=get(s,K(0x8150cb4),K(0x79d9128),8);
 put(s,K(0x8150cc0),K(0x79d9200),text+size);
 U data=get(s,K(0x8150cc8),K(0x79d9158),8);put(s,K(0x8150cd0),K(0x79d9208),data);
 size=get(s,K(0x8150cd8),K(0x79d9150),8);put(s,K(0x8150ce4),K(0x79d9210),data+size);
 U highest=get(s,K(0x8150cec),K(0x79d8968),8);
 if(!highest)stop(s,4,K(0x8150ee0),K(0x8150ee0),0);
 if(highest>UINT64_MAX-0x3fff)stop(s,4,K(0x8151614),K(0x8151614),0);
 put(s,K(0x8150d08),K(0x79d9070),(highest+0x3fff)&~UINT64_C(0x3fff));
 put(s,K(0x8150d14),K(0xaba3a70),0x4000);put(s,K(0x8150d20),K(0xaba2ab8),0x3fff);
 U v=14;if(!s->b||!s->b->write||!s->b->write(s->b->opaque,K(0x8150d2c),K(0xab82148),4,v))stop(s,2,K(0x8150d2c),K(0xab82148),4);s->r->writes++;
 put(s,K(0x8150d3c),K(0x79d9218),text);put(s,K(0x8150d44),K(0x79d9220),K(0x8740008));
 v=get(s,K(0x8150d4c),K(0x7a92d10),8);put(s,K(0x8150d54),K(0x7a9aa30),v);
 U pt=get(s,K(0x8150d58),K(0x7a92d28),8),px=get(s,K(0x8150d5c),K(0x79d90d8),8),end=v+pt;
 put(s,K(0x8150d6c),K(0x79d9228),end);put(s,K(0x8150d74),K(0x79d9230),v);
 U pc=get(s,K(0x8150d78),K(0x79d90d0),8);put(s,K(0x8150d90),K(0x79d9238),(px|pc)?end+px+pc:end);
 v=get(s,K(0x8150d98),K(0x79d90c0),8);put(s,K(0x8150da0),K(0x79d9240),v);
 size=get(s,K(0x8150da8),K(0x79d90c8),8);put(s,K(0x8150db4),K(0x79d9248),v+size);
 v=get(s,K(0x8150dbc),K(0x7a92d18),8);put(s,K(0x8150dc4),K(0x79d9250),v);
 size=get(s,K(0x8150dcc),K(0x79d90a8),8);put(s,K(0x8150dd8),K(0x79d9258),v+size);
 v=get(s,K(0x8150de0),K(0x79d9178),8);put(s,K(0x8150de8),K(0x79d9260),v);
 size=get(s,K(0x8150df0),K(0x79d9170),8);put(s,K(0x8150dfc),K(0x79d9268),v+size);
 service_table_call*c=&s->r->pending;*c=(service_table_call){.pc=K(0x8150e00),.target=K(0x8151668),.return_pc=K(0x8150e04),.defined_argument_mask=0};
 /* arm_vm_prot_init's source argument is __unused in this target profile. */
 service_table_callee_result q={.status=4,.stop=c->target,.missing=c->target};s->r->reached_protection=1;
 if(s->invoke)s->invoke(s->opaque,c,&q);
 if(q.status||!q.returned)stop(s,q.status?q.status:4,q.stop,q.missing,q.width);
 stop(s,4,c->return_pc,c->return_pc,0);
}
int vm_arm_vm_layout_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,arm_vm_layout_result*out){
 if(!out)return 4;
 memset(out,0,sizeof(*out));S s={.b=b,.r=out,.sp=sp,.profile=profile,.invoke=invoke,.opaque=opaque};
 if(setjmp(s.escape))return(int)out->status;
 if(!x||entry!=K(0x8150028))stop(&s,4,entry,entry,0);
 if(profile!=7)stop(&s,3,entry,0xd503237f,0);
 U header=K(0x700c000),count=get(&s,K(0x8150030),header+0x10,4);
 for(unsigned i=0;i<sizeof(queries)/sizeof(*queries);i++){
  segment(&s,&queries[i],header,&count);
  if(i==10)put(&s,K(0x8150550),sp+0x38,x[23]);
 }
 section(&s,0x8150848,0x709e331,0x705b89d,0x8150854,0x8150858,0x8150864,0x815086c,0x79d91a0,0x79d91a8);
 section(&s,0x815088c,0x70a1752,0x705b8a8,0x8150898,0x815089c,0x81508a8,0x81508b0,0x79d91b0,0x79d91b8);
 count=get(&s,K(0x81508b4),header+0x10,4);
 segment(&s,&hib,header,&count);
 U flags=get(&s,K(0x8150944),header+0x18,4);
 if(flags&UINT64_C(0x80000000)){
  out->fileset_header=get(&s,K(0x8150950),K(0x7ad5400),8);
  fileset(&s,out->fileset_header);
 }
 (void)ret;publish_layout(&s);return(int)out->status;
}
