/* Same-Bus bridge into the existing original-word formatter C map. */
#include "apfs_resource_name.h"
#include <stddef.h>
#include <string.h>

typedef mapper_word U;
typedef struct { U pc,kind,encoding,address,expected,desired,observed; } Event;
typedef struct {
    void *ctx;
    int (*read)(void *,U,void *,unsigned);
    int (*write)(void *,U,const void *,unsigned);
    int (*arch_read)(void *,unsigned,U *);
    int (*event)(void *,const Event *);
    int (*atomic_observe)(void *,U,U,unsigned);
} Environment;
typedef int (*Architecture)(void *,U,unsigned,U,U,U *);
typedef struct { U x[31],sp,pc,nzcv,error,detail; unsigned char q[32][16]; } Frame;
_Static_assert(sizeof(Frame)==800 && offsetof(Frame,q)==288,"original map frame ABI");
_Static_assert(sizeof(apfs_resource_name_state)==784,"public state ABI");
extern int reason3_run(Environment *,Architecture,Frame *);
extern U r77_current_pc(void);
extern U r77_current_step(void);
extern void r77_set_boundary(U);

typedef struct {
    const mapper_bus *bus;
    apfs_resource_name_result *result;
    Event last;
    unsigned awaiting_event;
} Context;

static void fault(Context *h,unsigned status,U pc,U address,unsigned width) {
    if(h->result->status)return;
    h->result->status=status;h->result->stop=pc;
    h->result->missing=address;h->result->width=width;
}
static int read_bytes(void *opaque,U address,void *buffer,unsigned width) {
    Context *h=opaque;unsigned char *bytes=buffer;U pc=r77_current_pc();
    for(unsigned j=0;j<width;j+=8){
        unsigned n=width-j<8?width-j:8;U value=0;
        if(!h->bus||!h->bus->read||!h->bus->read(h->bus->opaque,pc,address+j,n,&value)){
            fault(h,1,pc,address+j,n);return 0;
        }
        for(unsigned k=0;k<n;k++)bytes[j+k]=(unsigned char)(value>>(8*k));
        h->result->reads++;
    }
    return 1;
}
static int write_bytes(void *opaque,U address,const void *buffer,unsigned width) {
    Context *h=opaque;const unsigned char *bytes=buffer;U pc=r77_current_pc();
    for(unsigned j=0;j<width;j+=8){
        unsigned n=width-j<8?width-j:8;U value=0;
        for(unsigned k=0;k<n;k++)value|=(U)bytes[j+k]<<(8*k);
        if(!h->bus||!h->bus->write||!h->bus->write(h->bus->opaque,pc,address+j,n,value)){
            fault(h,2,pc,address+j,n);return 0;
        }
        h->result->writes++;
    }
    return 1;
}
static int architecture(void *opaque,U pc,unsigned word,U a,U b,U *out) {
    Context *h=opaque;unsigned kind;
    if(word==0xd503237fU)kind=17;
    else if(word==0xd65f0fffU)kind=18;
    else if(word==0xdac10230U)kind=21;
    else if((word&0xfffffc00U)==0xd73f0800U)kind=23;
    else {fault(h,3,pc,word,0);return 0;}
    *out=b;
    if(h->awaiting_event||!h->bus||!h->bus->action||
       !h->bus->action(h->bus->opaque,kind,pc,a,out)){
        fault(h,3,pc,word,0);return 0;
    }
    h->last=(Event){pc,3,word,0,a,b,*out};h->awaiting_event=1;
    h->result->actions++;
    return 1;
}
static int event(void *opaque,const Event *value) {
    Context *h=opaque;
    if(!h->awaiting_event||memcmp(value,&h->last,sizeof(*value))){
        fault(h,3,value->pc,value->encoding,0);return 0;
    }
    h->awaiting_event=0;
    return 1;
}
int apfs_resource_name_reference(const mapper_bus *bus,U entry,
    const apfs_resource_name_state *input,U return_pc,
    apfs_resource_name_result *result,apfs_resource_name_state *out) {
    if(!result||!input||!out)return 4;
    memset(result,0,sizeof(*result));*out=*input;
    if(entry!=UINT64_C(0xfffffe0008497994)||input->pc!=entry||input->nzcv>15){
        result->status=4;result->stop=entry;result->missing=entry;return 4;
    }
    Frame frame={0};memcpy(frame.x,input->x,sizeof(frame.x));
    memcpy(frame.q,input->q,sizeof(frame.q));
    frame.sp=input->sp;frame.pc=input->pc;frame.nzcv=input->nzcv;
    Context h={.bus=bus,.result=result};
    Environment env={.ctx=&h,.read=read_bytes,.write=write_bytes,.event=event};
    r77_set_boundary(return_pc);int rc=reason3_run(&env,architecture,&frame);r77_set_boundary(0);
    memcpy(out->x,frame.x,sizeof(out->x));memcpy(out->q,frame.q,sizeof(out->q));
    out->sp=frame.sp;out->pc=frame.pc;out->nzcv=frame.nzcv;
    result->value=frame.x[0];result->retired=r77_current_step();
    if(!result->status){
        result->stop=frame.pc;
        if(rc||frame.error||frame.pc!=return_pc||h.awaiting_event){
            result->status=frame.error==3?3:4;result->missing=frame.detail?frame.detail:frame.pc;
        }else result->returned=1;
    }
    return (int)result->status;
}
