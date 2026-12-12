#include "mmu_runtime_task_terminator.h"
/* Code reuse only. The caller supplies every current-reset byte and bank;
 * no Worker or bootstrap snapshot is constructed or restored here. */
#define runtime_worker_reference task_terminator_worker_code_internal
#include "mmu_runtime_worker.c"
#undef runtime_worker_reference

static void tt_mutex_drop(Worker*s)
{
    U*x=s->r->frame.x;
    x[8]=rd(s,0x9b964,x[0],8);x[9]=rd(s,0x9b96c,0xd9e28,8);
    x[8]&=2;x[9]|=x[8];x[10]=rd(s,0x9b97c,x[0],8);
    if(x[10]==x[9])wr(s,0x9b97c,x[0],x[8],8);
    cmp(s,x[10],x[9],64);
    if(x[10]!=x[9])halt(s,4,0xa5954,x[0],8);
    x[0]=0;
}
static void tt_mutex_take(Worker*s)
{
    U*x=s->r->frame.x;push(s,0x9baa8,0x20,20,19);pair(s,0x9baac,s->r->frame.sp+0x10,29,30);
    x[29]=s->r->frame.sp+0x10;x[19]=x[0];x[30]=0x9babc;
    x[8]=rd(s,0x9bae4,0xd9e28,8);x[9]=rd(s,0x9bae8,x[0],8)&3;
    x[10]=x[9]|x[8];x[11]=rd(s,0x9baf8,x[0],8);
    if(x[11]==x[9])wr(s,0x9baf8,x[0],x[10],8);
    cmp(s,x[11],x[9],64);
    if(x[11]==x[9])x[0]=0;
    else{
        x[9]=rd(s,0x9bb08,x[0],8)&~UINT64_C(3);cmp(s,x[8],x[9],64);
        unsigned recursive=x[8]==x[9];x[8]=UINT32_C(0x80000006);x[9]=0x20002;x[0]=recursive?x[9]:x[8];
    }
    x[8]=UINT32_C(0x80000006);x[30]=0x9bac4;cmp(s,x[0],x[8],32);
    if((uint32_t)x[0]==(uint32_t)x[8]){
        x[0]=x[19];loadpair(s,0x9bad4,s->r->frame.sp+0x10,29,30);
        pop(s,0x9bad8,0x20,20,19);halt(s,4,0xa5ae0,x[0],8);
    }
    loadpair(s,0x9bac8,s->r->frame.sp+0x10,29,30);pop(s,0xa5068,0x20,20,19);
}
static void tt_key_allocate(Worker*s)
{
    U*x=s->r->frame.x;push(s,0x9ffe0,0x20,20,19);pair(s,0x9ffe4,s->r->frame.sp+0x10,29,30);
    x[29]=s->r->frame.sp+0x10;
    if(!x[0])x[20]=3;
    else{
        x[19]=x[0];x[0]=0x50a9e0;x[30]=0xa0000;tt_mutex_take(s);
        if(x[0])x[20]=3;
        else{
            x[8]=0;x[9]=0x50a9d0;
            for(;;){cmp(s,x[8],16,64);if(x[8]==16){x[20]=3;break;}
                x[10]=rd(s,0xa0020,x[9]+x[8],1);if(!x[10]){
                    x[20]=0;x[10]=1;wr(s,0xa0040,x[9]+x[8],x[10],1);wr(s,0xa0044,x[19],x[8],2);break;
                }x[8]++;
            }
            x[0]=0x50a9e0;x[30]=0xa0054;tt_mutex_drop(s);
        }
    }
    loadpair(s,0xa0054,s->r->frame.sp+0x10,29,30);x[0]=(unsigned)x[20];pop(s,0xa5068,0x20,20,19);
}
static void tt_once(Worker*s)
{
    U*x=s->r->frame.x;s->r->frame.sp-=0x40;
    pair(s,0x9ff34,s->r->frame.sp+0x10,22,21);pair(s,0x9ff38,s->r->frame.sp+0x20,20,19);
    pair(s,0x9ff3c,s->r->frame.sp+0x30,29,30);x[29]=s->r->frame.sp+0x30;
    x[8]=rd(s,0x9ff44,x[0],1);
    if(!x[8]){
        x[20]=x[0]+8;x[19]=x[0];x[0]=x[20];x[21]=x[1];x[30]=0x9ff60;tt_mutex_take(s);
        x[8]=0x20002;cmp(s,x[0],x[8],32);
        if((uint32_t)x[0]==(uint32_t)x[8]||!(uint32_t)x[0]){
            x[8]=rd(s,0x9ff70,x[19]+0x10,4);cmp(s,x[8],UINT32_MAX,32);
            if((uint32_t)x[8]!=UINT32_MAX){x[8]=(unsigned)(x[8]+1);wr(s,0x9ff80,x[19]+0x10,x[8],4);}
        }
        x[8]=rd(s,0x9ff84,x[19],1);
        if(!x[8]){
            x[30]=0x9ff90;
            if(x[21]!=0x9df44)halt(s,4,x[21],x[21],0);
            x[0]=0x50ac32;tt_key_allocate(s);x[8]=1;wr(s,0x9ff94,x[19],x[8],1);
        }
        x[8]=rd(s,0x9ff98,x[20],8);wr(s,0x9ffa0,s->r->frame.sp+8,x[8],8);
        x[8]=rd(s,0x9ffa4,s->r->frame.sp+8,8);x[9]=rd(s,0x9ffa8,0xd9e28,8);x[8]&=~UINT64_C(3);
        cmp(s,x[9],x[8],64);
        if(x[9]==x[8]){
            x[8]=rd(s,0x9ffb8,x[19]+0x10,4);cmp(s,x[8],UINT32_MAX,32);
            unsigned release=(uint32_t)x[8]==UINT32_MAX;
            if(!release){U old=x[8];x[8]=(unsigned)(x[8]-1);cmp(s,old,1,32);wr(s,0x9ffc8,x[19]+0x10,x[8],4);release=!x[8];}
            if(release){x[30]=0x9ffd4;x[0]=x[20];tt_mutex_drop(s);}
        }
        (void)rd(s,0x9ffd4,x[19],1);
    }
    loadpair(s,0x9ffd8,s->r->frame.sp+0x30,29,30);
    loadpair(s,0xa557c,s->r->frame.sp+0x20,20,19);loadpair(s,0xa5580,s->r->frame.sp+0x10,22,21);
    s->r->frame.sp+=0x40;
}
static void tt_tls_set(Worker*s)
{
    U*x=s->r->frame.x;push(s,0x9c4bc,0x40,24,23);pair(s,0x9c4c0,s->r->frame.sp+0x10,22,21);
    pair(s,0x9c4c4,s->r->frame.sp+0x20,20,19);pair(s,0x9c4c8,s->r->frame.sp+0x30,29,30);
    x[29]=s->r->frame.sp+0x30;cmp(s,x[1],15,32);
    if((uint32_t)x[1]>15)x[0]=UINT32_C(0x80000001);
    else{
        x[21]=x[0];x[22]=UINT32_C(0x80000005);cmp(s,x[0],4,64);
        if(x[0]==4)x[0]=(unsigned)(x[22]+3);
        else{
            x[0]=0x50a9e0;x[19]=x[2];x[20]=(unsigned)x[1];x[30]=0x9c508;tt_mutex_take(s);
            if(!x[0]){
                x[8]=0x50a9d0;x[23]=rd(s,0x9c514,x[8]+(unsigned)x[20],1);x[0]=x[8]+0x10;
                x[30]=0x9c520;tt_mutex_drop(s);
                if(!x[23])x[0]=(unsigned)(x[22]+0xd);
                else{
                    cmp(s,x[20],3,32);
                    if((uint32_t)x[20]>3)halt(s,4,0x9c558,0x9f4a0,0);
                    x[8]=(unsigned)x[20];x[8]=x[21]+(x[8]<<3)+0x50;x[0]=0;
                    wr(s,0x9c53c,x[8],x[19],8);
                }
            }
        }
    }
    loadpair(s,0x9c548,s->r->frame.sp+0x30,29,30);
    loadpair(s,0xa5028,s->r->frame.sp+0x20,20,19);loadpair(s,0xa502c,s->r->frame.sp+0x10,22,21);
    pop(s,0xa5030,0x40,24,23);
}
static void tt_wait_enqueue(Worker*s)
{
    U*x=s->r->frame.x;s->r->frame.sp-=0x30;
    pair(s,0x9ac00,s->r->frame.sp+0x10,20,19);pair(s,0x9ac04,s->r->frame.sp+0x20,29,30);
    x[29]=s->r->frame.sp+0x20;x[19]=x[0];x[0]=rd(s,0x9ac14,0xd9e28,8);
    pair(s,0x9ac18,s->r->frame.sp,1,2);x[1]=rd(s,0x9ac1c,x[0]+0x28,1);
    x[8]=s->r->frame.sp;wr(s,0x9ac24,x[0]+0x18,x[8],8);x[8]=3;
    wr(s,0x9ac2c,x[0]+0x2a,x[8],1);x[20]=(unsigned)x[3];x[30]=0x9ac38;ready_remove(s);
    x[0]=(unsigned)x[20];x[30]=0x9ac40;spin_drop(s);x[30]=0x9ac44;request_schedule(s);
    halt(s,4,0x9ac44,0x9ac44,0);
}
static void tt_semaphore_wait(Worker*s)
{
    U*x=s->r->frame.x;s->r->frame.sp-=0x40;
    pair(s,0x9ab20,s->r->frame.sp+0x20,20,19);pair(s,0x9ab24,s->r->frame.sp+0x30,29,30);
    x[29]=s->r->frame.sp+0x30;x[9]=1;x[8]=rd(s,0x9ab38,0xd9cb0,8);
    wr(s,0x9ab3c,s->r->frame.sp+0x18,x[8],8);
    x[9]=rd(s,0x9ab40,x[0],8);if(x[9]==1)wr(s,0x9ab40,x[0],0,8);cmp(s,x[9],1,64);
    if(x[9]!=1){
        x[19]=x[0];x[0]=0x50ac34;x[30]=0x9ab7c;registry_lock(s);
        x[8]=rd(s,0x9ab7c,x[19],8);x[3]=(unsigned)x[0];cmp(s,x[8],3,64);
        if(x[8]>3)halt(s,4,0x9abd0,0x9ac74,0);
        if(!(x[8]&1)){
            x[8]=rd(s,0x9ab94,0xd9e28,8);wr(s,0x9ab9c,x[19],x[8],8);
            x[8]=rd(s,0x9aba0,s->r->frame.sp+0x18,8);x[9]=rd(s,0x9aba8,0xd9cb0,8);
            cmp(s,x[9],x[8],64);if(x[9]!=x[8])halt(s,4,0x9abf8,0x93528,0);
            x[0]=0;x[1]=x[19];x[2]=0;loadpair(s,0x9abc0,s->r->frame.sp+0x30,29,30);
            loadpair(s,0x9abc4,s->r->frame.sp+0x20,20,19);s->r->frame.sp+=0x40;tt_wait_enqueue(s);
        }
        x[0]=(unsigned)x[3];wr(s,0x9abec,x[19],0,8);x[30]=0x9abf4;spin_drop(s);
    }
    x[0]=0;x[8]=rd(s,0x9ab54,s->r->frame.sp+0x18,8);x[9]=rd(s,0x9ab5c,0xd9cb0,8);
    cmp(s,x[9],x[8],64);if(x[9]!=x[8])halt(s,4,0x9abf8,0x93528,0);
    loadpair(s,0x9ab68,s->r->frame.sp+0x30,29,30);loadpair(s,0x9ab6c,s->r->frame.sp+0x20,20,19);
    s->r->frame.sp+=0x40;
}
static void tt_enter(Worker*s)
{
    U*x=s->r->frame.x;s->r->receiver=x[0];s->r->frame.sp-=0x70;x[1]=x[30];x[30]=0x9dd78;
    for(unsigned i=0;i<5;i++)pair(s,0xa51a0+4*i,s->r->frame.sp+0x10+0x10*i,28-2*i,27-2*i);
    x[30]=x[1];pair(s,0x9dd7c,s->r->frame.sp+0x60,29,30);x[29]=s->r->frame.sp+0x60;
    x[20]=0x50ac32;x[1]=0x9df44;x[19]=x[0];x[0]=x[20]+0x66;x[30]=0x9dda0;tt_once(s);
    x[0]=rd(s,0x9dda4,0xd9e28,8);s->r->thread=x[0];x[1]=rd(s,0x9dda8,x[20],2);x[2]=x[19];x[30]=0x9ddb4;tt_tls_set(s);
    x[20]=x[19]+0x18;x[21]=x[19]+8;x[24]=x[19]+0x30;x[25]=1;
    x[8]=rd(s,0x9ddc4,x[19]+0x22,1);if(x[8])halt(s,4,0x9de18,0x9defc,0);
    x[8]=rd(s,0x9ddcc,x[21],8);wr(s,0x9ddd4,s->r->frame.sp+8,x[8],8);
    x[8]=rd(s,0x9ddd8,s->r->frame.sp+8,8);x[22]=rd(s,0x9dddc,0xd9e28,8);x[23]=x[8]&~UINT64_C(3);
    cmp(s,x[22],x[23],64);
    if(x[22]==x[23]){
        x[26]=rd(s,0x9ddec,x[19]+0x10,4);x[0]=x[21];wr(s,0x9ddf4,x[19]+0x10,0,4);
        x[30]=0x9ddfc;tt_mutex_drop(s);
    }
    x[0]=x[20];x[30]=0x9de04;tt_semaphore_wait(s);cmp(s,x[22],x[23],64);
    if(x[22]==x[23]){
        x[0]=x[21];x[30]=0x9de14;tt_mutex_take(s);wr(s,0x9de14,x[19]+0x10,x[26],4);
    }
    halt(s,4,0x9de18,0x9defc,0);
}
int runtime_task_terminator_reference(const mapper_bus*bus,const thread_svc_frame*initial,task_terminator_result*out)
{
    if(!out||!initial)return 4;
    memset(out,0,sizeof(*out));out->frame=*initial;
    Worker*s=calloc(1,sizeof(*s));if(!s){out->status=4;out->stop=initial->pc;return 4;}
    s->bus=bus;s->r=out;
    if(!setjmp(s->escape)){
        U*x=out->frame.x;
        if(initial->pc==0x9c254){
            push(s,0x9c254,0x10,29,30);x[29]=out->frame.sp;x[30]=0x9c260;
            if(x[1]!=0x9dd6c)halt(s,4,x[1],x[1],0);
        }else if(initial->pc!=0x9dd6c)halt(s,4,initial->pc,0x9dd6c,0);
        tt_enter(s);
    }
    if(out->stop==0x9b764&&!out->status){out->status=3;out->missing=UINT64_C(0xd4000001);out->width=4;}
    free(s);return(int)out->status;
}
