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
typedef struct {U call,type,step,reload,ldp,size_store,zero_store,base_store,found_count,name,size_var,base_var;} Query;
#define Q(c,t,s,r,l,f,z,b,n,str,sz,ba) {0x##c,0x##t,0x##s,0x##r,0x##l,0x##f,0x##z,0x##b,0x##n,0x##str,0x##sz,0x##ba}
static const Query queries[]={
 Q(8150080,8150068,8150054,8150050,8150088,815008c,81500a0,81500a8,8150090,70a0dcd,7a92d28,7a92d10),
 Q(81500f8,81500e0,81500cc,81500c8,8150100,8150104,8150114,815011c,8150108,70a18a5,79d90d0,79d9118),
 Q(815016c,8150154,8150140,815013c,8150174,8150178,8150188,8150190,815017c,70a1886,79d90d8,79d9120),
 Q(81501e0,81501c8,81501b4,81501b0,81501e8,81501ec,81501fc,8150204,81501f0,70a221a,79d9128,79d9010),
 Q(8150250,8150238,8150224,8150220,8150258,8150260,8150274,815027c,8150264,70a1752,79d9130,79d9138),
 Q(81502c8,81502b0,815029c,8150298,81502d0,81502d8,81502ec,81502f4,81502dc,709e331,79d9140,79d9148),
 Q(8150340,8150328,8150314,8150310,8150348,8150350,8150364,815036c,8150354,709f151,79d9150,79d9158),
 Q(81503b8,81503a0,815038c,8150388,81503c0,81503c8,81503dc,81503e4,81503cc,705b87a,79d90a0,79d9098),
 Q(8150430,8150418,8150404,8150400,8150438,8150440,8150454,815045c,8150444,709d1d5,79d90a8,7a92d18),
 Q(81504a8,8150490,815047c,8150478,81504b0,81504b8,81504cc,81504d4,81504bc,709d1a1,79d9160,79d9168),
 Q(8150520,8150508,81504f4,81504f0,8150528,8150530,8150544,815054c,8150534,709d1a7,79d9090,79d9088),
 Q(815059c,8150584,8150570,815056c,81505a4,81505ac,81505c0,81505c8,81505b0,70a1896,79d9170,79d9178),
 Q(8150614,81505fc,81505e8,81505e4,8150620,8150628,8150640,8150648,815062c,709d101,79d90c8,79d90c0),
 Q(8150694,815067c,8150668,8150664,815069c,81506a4,81506b8,81506c0,81506a8,70a18b6,79d89d0,79d89c8),
 Q(815070c,81506f4,81506e0,81506dc,8150714,815071c,8150730,8150738,8150720,70a18c5,79d90b0,79d90b8),
 Q(8150784,815076c,8150758,8150754,815078c,8150794,81507a8,81507b0,8150798,705b885,79d9180,79d9188),
 Q(81507fc,81507e4,81507d0,81507cc,8150808,8150810,8150824,815082c,0,705b88c,79d9190,79d9198)
};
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
 const Query text=Q(815099c,8150984,8150970,81509a4,81509c4,81509cc,81509bc,81509d8,81509d0,709e331,79d91d0,79d91d8);
 Range text_range=segment(s,&text,header,&n);
 U last=get(s,K(0x81509dc),K(0x79d9188),8),last_size=get(s,K(0x81509e4),K(0x79d9180),8);
 U start=last+last_size;
 put(s,K(0x81509f4),K(0x79d9120),start);
 put(s,K(0x81509fc),K(0x79d90d8),text_range.size+text_range.base-start);
 const Query data_const=Q(8150a44,8150a2c,8150a18,8150a4c,8150a68,8150a70,8150a60,8150a7c,8150a74,70a1752,79d91e0,79d91e8);
 Range dc=segment(s,&data_const,header,&n);
 last=get(s,K(0x8150a80),K(0x79d9198),8);last_size=get(s,K(0x8150a88),K(0x79d9190),8);start=last+last_size;
 put(s,K(0x8150a98),K(0x79d9118),start);put(s,K(0x8150aa0),K(0x79d90d0),dc.size+dc.base-start);
 const Query data=Q(8150ae8,8150ad0,8150abc,8150af0,8150b0c,8150b14,8150b04,8150b20,8150b18,709f151,79d91f0,79d91f8);
 Range dr=segment(s,&data,header,&n);
 U prelink=get(s,K(0x8150b28),K(0x79d9178),8);put(s,K(0x8150b38),K(0x79d9170),dr.size+dr.base-prelink);
 const Query pt=Q(8150b80,8150b68,8150b54,8150b88,8150b9c,8150ba0,8150b94,8150bac,8150ba4,70a0dcd,7a92d28,7a92d10);
 const Query pi=Q(8150bf4,8150bdc,8150bc8,8150bfc,8150c14,8150c1c,8150c0c,8150c28,8150c20,709d101,79d90c8,79d90c0);
 const Query link=Q(8150c70,8150c58,8150c44,8150c78,8150c90,8150c98,8150c88,8150ca0,0,709d1d5,79d90a8,7a92d18);
 (void)segment(s,&pt,header,&n);(void)segment(s,&pi,header,&n);(void)segment(s,&link,header,&n);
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
 const Query hib=Q(8150910,81508f8,81508e4,81508e0,8150918,8150920,8150930,8150938,0,705b8b4,79d91c0,79d91c8);
 segment(&s,&hib,header,&count);
 U flags=get(&s,K(0x8150944),header+0x18,4);
 if(flags&UINT64_C(0x80000000)){
  out->fileset_header=get(&s,K(0x8150950),K(0x7ad5400),8);
  fileset(&s,out->fileset_header);
 }
 (void)ret;publish_layout(&s);return(int)out->status;
}
