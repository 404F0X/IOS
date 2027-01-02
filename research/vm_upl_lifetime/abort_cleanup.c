#include "abort_cleanup.h"
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;U empty;unsigned empty_known;} Bridge;
static int read_memory(void*opaque,U pc,U a,unsigned n,U*out){Bridge*s=opaque;
 if(!s->b||!s->b->read||!s->b->read(s->b->opaque,pc,a,n,out))return 0;
 if(pc==K(81003c0)){s->empty=*out;s->empty_known=1;}return 1;}
static int read_physical(void*opaque,U pc,U a,unsigned n,U*out){Bridge*s=opaque;
 return s->b&&s->b->physical&&s->b->physical(s->b->opaque,pc,a,n,out);}
static int write_memory(void*opaque,U pc,U a,unsigned n,U v){Bridge*s=opaque;
 return s->b&&s->b->write&&s->b->write(s->b->opaque,pc,a,n,v);}
static int action(void*opaque,unsigned kind,U pc,U operand,U*out){Bridge*s=opaque;
 return s->b&&s->b->action&&s->b->action(s->b->opaque,kind,pc,operand,out);}
int upl_abort_cleanup_reference(const mapper_bus*b,U entry,const U input[31],U sp,unsigned profile,
 service_table_invoke_fn invoke,void*opaque,upl_abort_cleanup_result*out){
 if(!out)return 4;
 memset(out,0,sizeof(*out));Bridge bridge={.b=b};
 mapper_bus forwarded={.opaque=&bridge,.read=read_memory,.physical=read_physical,.write=write_memory,.action=action};
 int status=upl_abort_object_unlock_reference(&forwarded,entry,input,sp,profile,invoke,opaque,&out->objects);
 out->reads=out->objects.reads;out->writes=out->objects.writes;out->actions=out->objects.actions;
 upl_abort_finish_result*c=&out->objects.caller;
 if(status||!c->reached_boundary||c->stop!=K(810050c))return status;
 if(!bridge.empty_known){out->finish.status=4;out->finish.stop=K(810050c);return 4;}
 U r[31];memcpy(r,input,sizeof(r));r[21]=c->shadow;r[22]=c->vector;r[23]=bridge.empty;r[25]=c->upl;
 out->finish_entered=1;status=upl_abort_return_reference(b,K(810050c),r,sp,profile,invoke,opaque,&out->finish);
 out->reads+=out->finish.reads;out->writes+=out->finish.writes;return status;
}
