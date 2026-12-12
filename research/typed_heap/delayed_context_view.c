#include "delayed_context_view.h"
#include <string.h>
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef mapper_word U;
typedef struct {void *ctx;int (*read)(void *,U,U,unsigned,U *);
    int (*write)(void *,U,U,unsigned,U);} existing_environment;
extern int sep_views(existing_environment *,unsigned,U *);
typedef struct {const mapper_bus *bus;delayed_context_view_result *result;
    U count;} adapter;

static int load(void *opaque,U pc,U address,unsigned width,U *value){
    adapter *a=opaque;delayed_context_view_result *r=a->result;
    if(!a->bus->read(a->bus->opaque,pc,address,width,value)){
        r->status=1;r->stop=pc;r->missing=address;r->width=width;return 0;
    }
    r->reads++;return 1;
}
static int store(void *opaque,U pc,U address,unsigned width,U value){
    adapter *a=opaque;delayed_context_view_result *r=a->result;
    if(!a->bus->write(a->bus->opaque,pc,address,width,value)){
        r->status=2;r->stop=pc;r->missing=address;r->width=width;return 0;
    }
    r->writes++;
    if(address==K(7ad7d88)&&width==4)r->flags=(uint32_t)value;
    if(address==K(7ad7d8c)&&width==4)r->size_and_index=(uint32_t)value;
    if(address==a->count&&width==8)r->count=value;
    return 1;
}
int delayed_context_view_ingest_reference(const mapper_bus *bus,U count,
    U return_pc,delayed_context_view_result *result){
    if(!result)return 4;
    memset(result,0,sizeof(*result));result->stop=K(872ee28);
    if(!bus||!bus->read||!bus->write){result->status=4;return 4;}
    adapter a={bus,result,count};existing_environment e={&a,load,store};
    U args[6]={1,K(7ad7d60),K(7ad7da0),count,0,0};
    int rc=sep_views(&e,1,args);
    if(rc==1){result->stop=return_pc;result->returned=1;return 0;}
    if(!result->status)result->status=4;
    return (int)result->status;
}
