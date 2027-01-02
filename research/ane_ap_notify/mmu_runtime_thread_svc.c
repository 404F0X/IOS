#include "mmu_runtime_thread_svc.h"
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
/* Reuse only algorithms. Rename retained exports to avoid collisions when
 * linked with other real components; no old scheduler or worker state. */
#define bootstrap_scheduler_change thread_svc_retained_ready_change
#define bootstrap_scheduler_pick thread_svc_retained_ready_pick
#define bootstrap_scheduler_context thread_svc_retained_context_decode
#define bootstrap_svc_reference thread_svc_retained_transition
#define bootstrap_svc_context thread_svc_retained_context_encode
#define bootstrap_svc_ready thread_svc_retained_ready_invariant
#include "bootstrap_svc.c"
#undef bootstrap_svc_ready
#undef bootstrap_svc_context
#undef bootstrap_svc_reference
#undef bootstrap_scheduler_context
#undef bootstrap_scheduler_pick
#undef bootstrap_scheduler_change

#define rd thread_eret_retained_rd
#define wr thread_eret_retained_wr
#define bootstrap_scheduler_change thread_eret_retained_ready_change
#define bootstrap_scheduler_pick thread_eret_retained_ready_pick
#define bootstrap_scheduler_context thread_eret_retained_context_decode
#define bootstrap_eret_reference thread_eret_retained_transition
#include "bootstrap_eret.c"
#undef bootstrap_eret_reference
#undef bootstrap_scheduler_context
#undef bootstrap_scheduler_pick
#undef bootstrap_scheduler_change
#undef wr
#undef rd

int runtime_thread_eret_transition(const thread_svc_frame *frame,const thread_svc_bank *bank,
    unsigned profile,mapper_word word,thread_svc_transition_result *out)
{
    memset(out,0,sizeof(*out));out->frame=*frame;out->bank=*bank;out->stop=frame->pc;
    const unsigned needed[]={SVC_CURRENTEL,SVC_SPSEL,SVC_DAIF,SVC_SP_EL0,SVC_ELR,SVC_SPSR};
    for(unsigned j=0;j<sizeof(needed)/sizeof(*needed);j++)if(!(bank->known&(UINT64_C(1)<<needed[j]))){
        out->status=3;out->missing=needed[j];out->width=8;return 3;
    }
    const mapper_word *b=bank->values;mapper_word produced[4];
    if(profile!=SVC_PROFILE_EL1T_NO_ROUTING||word!=UINT64_C(0xd69f03e0)||
       b[SVC_CURRENTEL]!=4||b[SVC_SPSEL]!=1||b[SVC_DAIF]&~UINT64_C(0x3c0)||frame->nzcv>15||
       !thread_eret_retained_transition(b[SVC_SPSR],b[SVC_ELR],b[SVC_SP_EL0],
           (unsigned)(b[SVC_CURRENTEL]>>2),(unsigned)b[SVC_SPSEL],produced)){
        out->status=4;out->missing=word;return 4;
    }
    out->bank.values[SVC_SP_EL1]=frame->sp;out->bank.known|=UINT64_C(1)<<SVC_SP_EL1;
    out->bank.values[SVC_CURRENTEL]=4;out->bank.values[SVC_SPSEL]=0;out->bank.values[SVC_DAIF]=produced[2];
    out->frame.pc=produced[0];out->frame.sp=produced[1];out->frame.nzcv=produced[3];
    out->stop=out->frame.pc;out->completed=1;return 0;
}

int runtime_thread_svc_transition(const thread_svc_frame *frame,const thread_svc_bank *bank,
    unsigned profile,mapper_word word,thread_svc_transition_result *out)
{
    memset(out,0,sizeof(*out));out->frame=*frame;out->bank=*bank;out->stop=frame->pc;
    const unsigned needed[]={SVC_CURRENTEL,SVC_SPSEL,SVC_DAIF,SVC_VBAR,SVC_SP_EL1};
    for(unsigned j=0;j<sizeof(needed)/sizeof(*needed);j++)if(!(bank->known&(UINT64_C(1)<<needed[j]))){
        out->status=3;out->missing=needed[j];out->width=8;return 3;
    }
    const mapper_word *b=bank->values;
    if(profile!=SVC_PROFILE_EL1T_NO_ROUTING||word!=UINT64_C(0xd4000001)||
       b[SVC_CURRENTEL]!=4||b[SVC_SPSEL]||b[SVC_DAIF]&~UINT64_C(0x3c0)||
       frame->nzcv>15||(b[SVC_VBAR]&0x7ff)||!b[SVC_SP_EL1]||(b[SVC_SP_EL1]&15)){
        out->status=4;out->missing=word;return 4;
    }
    mapper_word produced[6];
    thread_svc_retained_transition(frame->nzcv,b[SVC_DAIF],frame->pc,frame->sp,
        b[SVC_SP_EL1],b[SVC_VBAR],produced);
    out->bank.values[SVC_ELR]=produced[0];out->bank.values[SVC_SPSR]=produced[1];
    out->bank.values[SVC_ESR]=produced[2];out->bank.values[SVC_SP_EL0]=produced[3];
    out->bank.values[SVC_DAIF]=0x3c0;out->bank.values[SVC_SPSEL]=1;
    out->bank.known|=(UINT64_C(1)<<SVC_ELR)|(UINT64_C(1)<<SVC_SPSR)|
        (UINT64_C(1)<<SVC_ESR)|(UINT64_C(1)<<SVC_SP_EL0);
    out->frame.pc=produced[4];out->frame.sp=produced[5];
    out->stop=out->frame.pc;out->completed=1;return 0;
}

typedef struct {const mapper_bus *bus;thread_svc_context_result *out;jmp_buf escape;} Save;
static void svc_halt(Save *s,unsigned status,mapper_word pc,mapper_word missing,unsigned width)
{
    s->out->status=status;s->out->stop=pc;s->out->missing=missing;s->out->width=width;
    s->out->frame.pc=pc;longjmp(s->escape,1);
}
static mapper_word svc_read(Save *s,mapper_word pc,mapper_word address,unsigned width)
{
    mapper_word value=0;
    if(!s->bus||!s->bus->read||!s->bus->read(s->bus->opaque,pc,address,width,&value))
        svc_halt(s,1,pc,address,width);
    s->out->reads++;return value;
}
static void svc_write(Save *s,mapper_word pc,mapper_word address,mapper_word value)
{
    if(!s->bus||!s->bus->write||!s->bus->write(s->bus->opaque,pc,address,8,value))
        svc_halt(s,2,pc,address,8);
    s->out->writes++;
}
static void svc_pair(Save *s,mapper_word pc,mapper_word address,mapper_word low,mapper_word high)
{svc_write(s,pc,address,low);svc_write(s,pc,address+8,high);}
static mapper_word svc_mrs(Save *s,mapper_word pc,mapper_word word)
{
    mapper_word value=0;
    if(!s->bus||!s->bus->action||!s->bus->action(s->bus->opaque,MAPPER_MRS,pc,word,&value))
        svc_halt(s,3,pc,word,8);
    s->out->actions++;return value;
}
int runtime_thread_svc_context(const mapper_bus *bus,const thread_svc_frame *initial,
    thread_svc_context_result *out)
{
    memset(out,0,sizeof(*out));out->frame=*initial;
    Save *s=calloc(1,sizeof(*s));if(!s){out->status=4;out->stop=initial->pc;return 4;}
    s->bus=bus;s->out=out;
    if(!setjmp(s->escape)){
        mapper_word *x=out->frame.x;
        if(initial->pc==0x92c20){
            out->context=x[0];out->mode=x[20];out->exception_class=x[19];
            goto save_floating_point;
        }
        if(initial->pc!=0x92800&&initial->pc!=0x92804)svc_halt(s,4,initial->pc,0x92800,0);
        if(initial->pc==0x92800)out->frame.sp-=0x348;
        svc_pair(s,0x92804,out->frame.sp,x[0],x[1]);
        x[1]=svc_mrs(s,0x92808,UINT64_C(0xd5385201));x[1]=(x[1]>>26)&63;
        out->exception_class=x[1];
        x[0]=svc_mrs(s,0x92810,UINT64_C(0xd53bd060));
        if(x[0]){
            svc_pair(s,0x92818,x[0]+0x10,x[2],x[3]);svc_pair(s,0x9281c,x[0]+0x20,x[4],x[5]);
            x[2]=svc_read(s,0x92820,out->frame.sp,8);x[3]=svc_read(s,0x92820,out->frame.sp+8,8);
            svc_pair(s,0x92824,x[0],x[2],x[3]);out->frame.sp+=0x348;x[2]=0;
        }else{
            x[0]=out->frame.sp;
            svc_pair(s,0x92838,x[0]+0x10,x[2],x[3]);svc_pair(s,0x9283c,x[0]+0x20,x[4],x[5]);x[2]=1;
        }
        out->context=x[0];out->mode=x[2];
        x[3]=svc_mrs(s,0x92844,UINT64_C(0xd5384103));x[4]=x[0]+0x110;
        for(unsigned i=6;i<30;i+=2)svc_pair(s,0x92bd0+(i-6)*2,x[0]+i*8,x[i],x[i+1]);
        svc_pair(s,0x92c00,x[0]+0xf0,x[30],x[3]);x[19]=x[1];x[20]=x[2];
        x[5]=svc_mrs(s,0x92c0c,UINT64_C(0xd5384025));
        x[3]=svc_mrs(s,0x92c10,UINT64_C(0xd5384003));
        svc_pair(s,0x92c14,x[0]+0x100,x[5],x[3]);
        x[6]=svc_mrs(s,0x92c18,UINT64_C(0xd5381046));
        svc_write(s,0x92c1c,x[4],x[6]);x[4]+=8;
save_floating_point:
        x[3]=svc_mrs(s,0x92c20,UINT64_C(0xd53b4423));
        x[5]=svc_mrs(s,0x92c24,UINT64_C(0xd53b4405));
        svc_pair(s,0x92c28,x[4],x[3],x[5]);x[4]+=0x210;
        for(unsigned pair=0;pair<16;pair++)for(unsigned beat=0;beat<4;beat++){
            mapper_word value=0;memcpy(&value,out->frame.q+pair*32+beat*8,8);
            svc_write(s,0x92c30+pair*4,x[4]-0x200+pair*32+beat*8,value);
        }
        out->context_complete=1;out->frame.pc=out->stop=0x92c70;
    }
    free(s);return out->status;
}
