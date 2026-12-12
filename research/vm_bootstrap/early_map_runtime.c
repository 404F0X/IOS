#include "early_map_runtime.h"
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {
 const mapper_bus*real;mapper_bus bus;unsigned profile;
 service_table_invoke_fn next;void*opaque;early_map_runtime_result*r;
} R;
static int read_bus(void*o,U pc,U a,unsigned n,U*v){R*r=o;return r->real->read&&r->real->read(r->real->opaque,pc,a,n,v);}
static int physical_bus(void*o,U pc,U a,unsigned n,U*v){R*r=o;return r->real->physical&&r->real->physical(r->real->opaque,pc,a,n,v);}
static int write_bus(void*o,U pc,U a,unsigned n,U v){
 R*r=o;int ok=r->real->write&&r->real->write(r->real->opaque,pc,a,n,v);
 if(ok&&pc==K(80d4f1c)&&!r->r->map)r->r->map=a-0x10;
 if(ok&&pc==K(80d4fc8))r->r->holes=a-0x10;
 return ok;
}
static int action_bus(void*o,unsigned k,U pc,U w,U*v){R*r=o;return r->real->action&&r->real->action(r->real->opaque,k,pc,w,v);}
static int invoke(void*o,const service_table_call*c,service_table_callee_result*out){
 R*r=o;
 if(c->target==K(8138d14)&&r->r->random_calls<2){
  U args[31]={0};memcpy(args,c->arguments,sizeof(c->arguments));
  early_prng_result*p=&r->r->random[r->r->random_calls++];
  vm_early_prng_reference(&r->bus,c->target,args,c->return_pc,r->profile,r->next,r->opaque,p);
  *out=(service_table_callee_result){.value=p->value,.stop=p->stop,.missing=p->missing,.width=p->width,.status=p->status,.returned=p->returned};
  return !p->status&&p->returned;
 }
 r->r->pending=*c;
 if(r->next)return r->next(r->opaque,c,out);
 *out=(service_table_callee_result){.status=4,.stop=c->target,.missing=c->target};return 0;
}
int vm_early_map_runtime_reference(const mapper_bus*b,const U x[31],U ret,
 unsigned profile,service_table_invoke_fn next,void*opaque,early_map_runtime_result*out){
 if(!out)return 4;
 memset(out,0,sizeof(*out));R r={.real=b,.profile=profile,.next=next,.opaque=opaque,.r=out};
 r.bus=(mapper_bus){&r,read_bus,physical_bus,write_bus,action_bus};
 vm_early_map_allocate_connected_reference(&r.bus,K(80d4ed8),x,ret,profile,invoke,&r,&out->allocator);
 early_map_allocate_result*a=&out->allocator;
 out->value=a->value;out->stop=a->stop;out->missing=a->missing;out->width=a->width;out->status=a->status;out->returned=a->returned;
 if(a->status)out->pending=a->pending;
 return(int)out->status;
}
int vm_early_map_runtime_bootstrap_reference(const mapper_bus*b,U source,
 U generator,const U x[31],U ret,unsigned profile,
 service_table_invoke_fn next,void*opaque,early_map_bootstrap_result*out){
 if(!out)return 4;
 memset(out,0,sizeof(*out));
 vm_early_prng_bootstrap_reference(b,source,generator,ret,profile,&out->producer);
 if(out->producer.status||!out->producer.returned){
  early_prng_result*p=&out->producer;
  out->status=p->status?p->status:4;out->stop=p->stop;
  out->missing=p->missing;out->width=p->width;return(int)out->status;
 }
 vm_early_map_runtime_reference(b,x,ret,profile,next,opaque,&out->consumer);
 early_map_runtime_result*c=&out->consumer;
 out->value=c->value;out->stop=c->stop;out->missing=c->missing;
 out->width=c->width;out->status=c->status;out->returned=c->returned;
 return(int)out->status;
}
