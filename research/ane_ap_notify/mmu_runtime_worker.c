#include "mmu_runtime_worker.h"
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
typedef mapper_word U;
typedef struct {const mapper_bus *bus;worker_result *r;jmp_buf escape;} Worker;
static void halt(Worker *s,unsigned status,U pc,U missing,unsigned width)
{
    s->r->status=status;s->r->frame.pc=s->r->stop=pc;
    s->r->missing=missing;s->r->width=width;longjmp(s->escape,1);
}
static U rd(Worker *s,U pc,U address,unsigned width)
{
    U value=0;
    if(!s->bus||!s->bus->read||!s->bus->read(s->bus->opaque,pc,address,width,&value))
        halt(s,1,pc,address,width);
    s->r->reads++;return value;
}
static void wr(Worker *s,U pc,U address,U value,unsigned width)
{
    if(!s->bus||!s->bus->write||!s->bus->write(s->bus->opaque,pc,address,width,value))
        halt(s,2,pc,address,width);
    s->r->writes++;
}
static U action(Worker *s,unsigned kind,U pc,U operand)
{
    U value=0;
    if(!s->bus||!s->bus->action||!s->bus->action(s->bus->opaque,kind,pc,operand,&value))
        halt(s,3,pc,operand,8);
    s->r->actions++;return value;
}
static void pair(Worker *s,U pc,U address,unsigned a,unsigned b)
{U *x=s->r->frame.x;wr(s,pc,address,x[a],8);wr(s,pc,address+8,x[b],8);}
static void loadpair(Worker *s,U pc,U address,unsigned a,unsigned b)
{U low=rd(s,pc,address,8),high=rd(s,pc,address+8,8);s->r->frame.x[a]=low;s->r->frame.x[b]=high;}
static void push(Worker *s,U pc,U size,unsigned a,unsigned b)
{U sp=s->r->frame.sp-size;pair(s,pc,sp,a,b);s->r->frame.sp=sp;}
static void pop(Worker *s,U pc,U size,unsigned a,unsigned b)
{loadpair(s,pc,s->r->frame.sp,a,b);s->r->frame.sp+=size;}
static void cmp(Worker *s,U a,U b,unsigned bits)
{
    U mask=bits==32?UINT32_MAX:UINT64_MAX,sign=UINT64_C(1)<<(bits-1);
    a&=mask;b&=mask;U d=(a-b)&mask;
    s->r->frame.nzcv=((d&sign)?8:0)|(!d?4:0)|(a>=b?2:0)|(((a^b)&(a^d)&sign)?1:0);
}
/* Actual vtable clock method, including the sign/magnitude offset. */
static void clock_read(Worker *s)
{
    U *x=s->r->frame.x;
    x[8]=action(s,MAPPER_MRS,0x94644,UINT64_C(0xd53be028));
    x[9]=rd(s,0x94648,x[0]+0x5c,1);x[10]=rd(s,0x9464c,x[0]+0x38,8);
    cmp(s,x[9],0,32);x[9]=x[9]?0-x[10]:x[10];x[0]=x[9]+x[8];
}
static void clock_method(Worker *s)
{
    U *x=s->r->frame.x;x[8]=rd(s,0xa50d8,x[8]+0x18,8);
    if(x[8]!=0x94644)halt(s,4,x[8],x[8],0);
    clock_read(s);
}
/* A4A98 mode gate, including its real compiler save/restore traffic. */
static void mode_gate(Worker *s)
{
    U *x=s->r->frame.x;push(s,0xa4a98,0x30,22,21);
    pair(s,0xa4a9c,s->r->frame.sp+0x10,20,19);
    pair(s,0xa4aa0,s->r->frame.sp+0x20,29,30);x[29]=s->r->frame.sp+0x20;
    x[8]=0xb0380;x[8]=rd(s,0xa4ab0,x[8],1);
    if(x[8]&16){
        x[8]=0x50acb1;x[9]=rd(s,0xa4ac0,x[8],1);
        if(x[9]){
            x[9]=rd(s,0xa4ac8,x[8]+5,1);
            if(!x[9]){
                x[8]=rd(s,0xa4ad0,x[8]+4,1);x[20]=(unsigned)x[0];cmp(s,x[8],(unsigned)x[0],32);
                if(x[8]!=(unsigned)x[0])halt(s,4,0xa4ae8,0xa4ae8,0);
            }
        }
    }
    loadpair(s,0xa4ae0,s->r->frame.sp+0x20,29,30);
    loadpair(s,0xa510c,s->r->frame.sp+0x10,20,19);pop(s,0xa5110,0x30,22,21);
}
/* 94660 saves the old IRQ mask; its optional timing producer is live. */
static void mask_enter(Worker *s)
{
    U *x=s->r->frame.x;push(s,0x94660,0x20,20,19);
    pair(s,0x94664,s->r->frame.sp+0x10,29,30);x[29]=s->r->frame.sp+0x10;
    x[8]=action(s,MAPPER_MRS,0x9466c,UINT64_C(0xd53b4228));
    (void)action(s,MAPPER_DAIFSET,0x94670,2);x[19]=x[8]&0x80;
    if(!(x[8]&0x80)){
        x[8]=0xb0380;x[8]=rd(s,0x94684,x[8],1);
        if(x[8]&4){
            x[20]=0x50a000;x[8]=rd(s,0x94690,x[20]+0xb18,8);
            if(x[8]){
                x[0]=0xd9d08;x[8]=rd(s,0x946a0,x[0],8);x[30]=0x946a8;clock_method(s);
                x[8]=rd(s,0x946a8,x[20]+0xb18,8);x[30]=0x946b0;
                x[1]=0;wr(s,0xa52d4,x[8]+0x20,x[0],8);x[9]=rd(s,0xa52d8,x[8]+0x38,8);
                x[0]=1;x[9]++;wr(s,0xa52e4,x[8]+0x38,x[9],8);mode_gate(s);
            }
        }
    }
    loadpair(s,0x946b0,s->r->frame.sp+0x10,29,30);x[8]=x[19]>>7;
    pop(s,0x946b8,0x20,20,19);x[0]=(unsigned)x[8]^1u;
}
static void mask_exit_after_clock(Worker *s)
{
    U *x=s->r->frame.x;x[30]=0x94704;
    U sp=s->r->frame.sp-0x10;wr(s,0xa57ec,sp,x[30],8);s->r->frame.sp=sp;
    x[8]=rd(s,0xa57f0,x[19]+0xb18,8);x[1]=x[0];x[0]=x[8]+0x20;x[30]=0xa5800;
    x[8]=rd(s,0xa4b74,x[0],8);
    if(x[8]){
        x[9]=0x50a000;x[10]=1;x[8]=rd(s,0xa4b84,x[0],8);wr(s,0xa4b88,x[9]+0xb09,x[10],1);
        x[8]=x[1]-x[8];x[10]=rd(s,0xa4b90,x[0]+8,8);x[10]+=x[8];
        wr(s,0xa4b98,x[0]+8,x[10],8);wr(s,0xa4b9c,x[0],0,8);wr(s,0xa4ba0,x[9]+0xb09,0,1);
    }
    x[0]=x[8];x[0]=0;x[1]=0;x[30]=rd(s,0xa5808,s->r->frame.sp,8);s->r->frame.sp+=0x10;
    x[30]=0x94708;mode_gate(s);
}
static void mask_exit_finish(Worker *s)
{
    (void)action(s,MAPPER_DAIFCLR,0x94708,2);
    loadpair(s,0x9470c,s->r->frame.sp+0x10,29,30);pop(s,0x94710,0x20,20,19);
}
static void mask_exit(Worker *s)
{
    U *x=s->r->frame.x;if(!(unsigned)x[0])return;
    push(s,0x946c8,0x20,20,19);pair(s,0x946cc,s->r->frame.sp+0x10,29,30);
    x[29]=s->r->frame.sp+0x10;x[8]=0xb0380;x[8]=rd(s,0x946dc,x[8],1);
    if(x[8]&4){
        x[19]=0x50a000;x[8]=rd(s,0x946e8,x[19]+0xb18,8);
        if(x[8]){
            x[0]=0xd9d08;x[8]=rd(s,0x946f8,x[0],8);x[30]=0x94700;clock_method(s);
            mask_exit_after_clock(s);
        }
    }
    mask_exit_finish(s);
}
static void registry_lock(Worker *s)
{
    U *x=s->r->frame.x;push(s,0x968a4,0x20,20,19);
    pair(s,0x968a8,s->r->frame.sp+0x10,29,30);x[29]=s->r->frame.sp+0x10;
    x[19]=x[0];x[30]=0x968b8;mask_enter(s);x[9]=rd(s,0x968b8,x[19],4);
    if((unsigned)x[9])x[0]=0x20002;
    else {x[8]=(unsigned)x[0];x[0]=0;x[8]=(unsigned)(x[8]+1);wr(s,0x968d4,x[19],x[8],4);}
    loadpair(s,0x968d8,s->r->frame.sp+0x10,29,30);pop(s,0xa5068,0x20,20,19);
}
static void registry_lookup(Worker *s)
{
    U *x=s->r->frame.x;push(s,0x9bf28,0x20,20,19);
    pair(s,0x9bf2c,s->r->frame.sp+0x10,29,30);x[29]=s->r->frame.sp+0x10;
    x[8]=0x50a5a0;x[19]=x[0];x[0]=x[8];x[30]=0x9bf48;registry_lock(s);
    x[8]=0x50a000;x[8]=rd(s,0x9bf4c,x[8]+0xe18,4);cmp(s,x[8],x[19],64);
    if(x[8]>x[19]){
        x[8]=0x50a000;x[8]=rd(s,0x9bf5c,x[8]+0xe10,8);
        x[19]=rd(s,0x9bf60,x[8]+x[19]*8,8);
    }else x[19]=0;
    s->r->thread=x[19];x[0]=0x50a5a0;x[30]=0x9bf70;
    x[9]=rd(s,0x968e0,x[0],4);x[8]=x[0];x[0]=(unsigned)(x[9]-1);
    wr(s,0x968ec,x[8],0,4);mask_exit(s);
}
static void spin_drop(Worker *s)
{
    U *x=s->r->frame.x;x[8]=0x50ac34;x[1]=(unsigned)x[0];x[0]=x[8];
    if((unsigned)x[1])return;
    x[9]=rd(s,0x968e0,x[0],4);x[8]=x[0];x[0]=(unsigned)(x[9]-1);
    wr(s,0x968ec,x[8],0,4);mask_exit(s);
}
/* Existing ready-queue unlink algorithm, retaining the actual live registers. */
static void ready_remove(Worker *s)
{
    U *x=s->r->frame.x;x[8]=rd(s,0x9ba40,x[0],8);x[10]=rd(s,0x9ba40,x[0]+8,8);x[9]=0x50a5b8;
    if(x[8]){
        wr(s,0x9ba50,x[8]+8,x[10],8);x[10]=rd(s,0x9ba54,x[0]+8,8);x[11]=(unsigned)x[1];
    }else{
        x[12]=x[9]+((U)(unsigned)x[1]<<4);x[11]=(unsigned)x[1];wr(s,0x9ba68,x[12]+8,x[10],8);
    }
    wr(s,0x9ba6c,x[10],x[8],8);x[8]=x[11]<<4;x[8]=rd(s,0x9ba74,x[9]+x[8],8);
    if(!x[8]){
        x[8]=0x50a000;x[9]=rd(s,0x9ba80,x[8]+0x5a8,8);x[10]=UINT64_C(1)<<(x[11]&63);
        x[9]&=~x[10];wr(s,0x9ba90,x[8]+0x5a8,x[9],8);
    }
    x[8]=0x50a000;x[9]=rd(s,0x9ba98,x[8]+0x5b0,4);x[9]=(unsigned)(x[9]-1);wr(s,0x9baa0,x[8]+0x5b0,x[9],4);
}
static void request_schedule(Worker *s)
{
    U *x=s->r->frame.x;s->r->frame.sp-=0x60;
    pair(s,0x9b6c4,s->r->frame.sp+0x20,24,23);pair(s,0x9b6c8,s->r->frame.sp+0x30,22,21);
    pair(s,0x9b6cc,s->r->frame.sp+0x40,20,19);pair(s,0x9b6d0,s->r->frame.sp+0x50,29,30);
    x[29]=s->r->frame.sp+0x50;x[23]=action(s,MAPPER_MRS,0x9b6d8,UINT64_C(0xd53b4237));
    x[30]=0x9b6e0;mask_enter(s);x[19]=(unsigned)x[0];x[30]=0x9b6e8;x[0]=0x50ac34;registry_lock(s);
    x[22]=0xd9000;x[8]=rd(s,0x9b6ec,x[22]+0xe28,8);x[20]=(unsigned)x[0];cmp(s,x[8],4,64);
    if(x[8]==4)halt(s,4,0x9b7c8,0x9b7c8,0);
    x[30]=0x9b700;x[8]=action(s,MAPPER_MRS,0x94754,UINT64_C(0xd5384248));
    U flags=x[8]&12;s->r->frame.nzcv=flags?0:4;
    if(!flags)halt(s,4,0x94770,0xa5554,0);
    x[8]=action(s,MAPPER_MRS,0x94760,UINT64_C(0xd5384208));flags=x[8]&1;
    s->r->frame.nzcv=flags?0:4;x[0]=!flags;
    x[8]=0x50a000;x[10]=rd(s,0x9b704,x[8]+0xc29,1);x[21]=(unsigned)x[0];
    if((unsigned)x[0]){
        x[11]=rd(s,0x9b710,x[22]+0xe28,8);flags=x[23]&0x80;s->r->frame.nzcv=flags?0:4;
        x[8]=!flags;x[9]=rd(s,0x9b71c,x[11]+0x2a,1);x[12]=(unsigned)x[8]|(unsigned)x[10];x[8]=(x[23]>>7)&1;
        cmp(s,x[12],1,32);if((unsigned)x[12]!=1)halt(s,4,0x9b814,0x9b814,0);
        x[12]=(unsigned)x[8]|(unsigned)x[10];cmp(s,x[12],1,32);
        if((unsigned)x[12]==1&&(unsigned)x[9])halt(s,4,0x9b7e8,0x9b7e8,0);
    }
    if(x[10]&1)halt(s,4,0x9b7b8,0x9b7b8,0);
    x[23]=0x50a000;x[0]=(unsigned)x[20];x[23]+=0xc28;wr(s,0x9b750,x[23]+2,0,1);
    x[30]=0x9b758;spin_drop(s);x[8]=1;wr(s,0x9b75c,x[23],x[8],1);
    if(!(unsigned)x[21])halt(s,4,0x9b768,0x9b660,0);
    s->r->completed=1;halt(s,0,0x9b764,0,0);
}
/* Actual command7 registration and command6 state2 dispatch. */
static void command_return(Worker *s)
{
    U *x=s->r->frame.x;loadpair(s,0x9bf70,s->r->frame.sp+0x10,29,30);
    x[0]=x[19];pop(s,0xa51e4,0x20,20,19);
    if(!x[0])halt(s,4,0x9bc94,0x9bc94,0);
    x[19]=0x80000001;x[8]=(unsigned)(x[21]-4);cmp(s,x[8],7,32);
    if(x[8]>7)halt(s,4,0x9bed4,0x9bed4,0);
    x[9]=0x9bef0;x[10]=0x9bc74;
    x[11]=(U)(int64_t)(int32_t)rd(s,0x9bc78,x[9]+x[8]*4,4);x[10]+=x[11];x[20]=x[0];
    if(x[10]==0x9bcb8){wr(s,0x9bcb8,x[20]+0x18,x[22],8);x[19]=0;}
    else if(x[10]==0x9bc9c){
        x[30]=0x9bca0;x[0]=0x50ac34;registry_lock(s);
        x[8]=rd(s,0x9bca0,x[20]+0x2a,1);x[21]=(unsigned)x[0];cmp(s,x[8],x[22],64);
        if(x[8]==x[22]){x[30]=0x9bcb4;x[0]=(unsigned)x[21];spin_drop(s);x[19]=0;}
        else{
            x[23]=0;x[19]=0x80000001;cmp(s,x[22],5,64);
            if(x[22]>5)halt(s,4,0x9bec8,0xa559c,0);
            x[9]=0x9bf10;x[10]=0x9bd2c;x[11]=(U)(int64_t)(int32_t)rd(s,0x9bd30,x[9]+x[22]*4,4);x[10]+=x[11];
            if(x[10]!=0x9be48)halt(s,4,x[10],x[10],0);
            x[8]=rd(s,0x9be48,x[20]+0x18,8);
            if(x[8]){
                x[1]=rd(s,0x9be50,x[20]+0x28,1);x[0]=x[20];x[30]=0x9be5c;ready_remove(s);
                x[8]=0xd9000;x[9]=rd(s,0x9be60,x[8]+0xe20,8);x[19]=0;x[23]=1;
                wr(s,0x9be6c,x[20],0,8);wr(s,0x9be6c,x[20]+8,x[9],8);
                wr(s,0x9be70,x[9],x[20],8);wr(s,0x9be74,x[8]+0xe20,x[20],8);
                x[8]=2;wr(s,0x9be8c,x[20]+0x2a,x[8],1);
            }else{x[23]=0;x[19]=0;}
            x[30]=0x9becc;x[0]=(unsigned)x[21];spin_drop(s);
            if(x[23]&1){x[30]=0x9bed4;request_schedule(s);}
        }
    }else halt(s,4,x[10],x[10],0);
    loadpair(s,0x9bed4,s->r->frame.sp+0x30,29,30);x[0]=(unsigned)x[19];
    loadpair(s,0xa5028,s->r->frame.sp+0x20,20,19);
    loadpair(s,0xa502c,s->r->frame.sp+0x10,22,21);pop(s,0xa5030,0x40,24,23);
}
static void command_dispatch(Worker *s)
{
    U *x=s->r->frame.x;push(s,0x9bc20,0x40,24,23);pair(s,0x9bc24,s->r->frame.sp+0x10,22,21);
    pair(s,0x9bc28,s->r->frame.sp+0x20,20,19);pair(s,0x9bc2c,s->r->frame.sp+0x30,29,30);
    x[29]=s->r->frame.sp+0x30;x[22]=x[2];x[21]=(unsigned)x[1];x[8]=0xd9000;
    if(!x[0])x[0]=rd(s,0x9bee0,x[8]+0xe28,8);
    cmp(s,x[0],4,64);if(x[0]==4)x[0]=UINT32_MAX;
    else x[0]=rd(s,0x9bc4c,x[0]+0x10,8);
    x[24]=rd(s,0x9bc50,x[8]+0xe28,8);x[30]=0x9bc58;registry_lookup(s);command_return(s);
}
static void worker_after_command7(Worker *s)
{
    U *x=s->r->frame.x;x[9]=rd(s,0xa3d64,x[19],4);x[8]=rd(s,0xa3d68,x[19]+0x58,4);
    x[22]=rd(s,0xa3d6c,x[19]+0x10,4);x[2]=rd(s,0xa3d70,x[19]+0x14,4);
    x[10]=rd(s,0xa3d74,x[19]+0x44,4);
    if((unsigned)x[10])halt(s,4,0xa3d7c,0xa3d7c,0);
    cmp(s,x[2],x[22],32);
    if((unsigned)x[2]==(unsigned)x[22]){
        if(!(unsigned)x[9]&&(unsigned)x[8])halt(s,4,0xa3ea4,0xa3ea4,0);
        x[30]=0xa3f44;x[0]=0;x[1]=6;x[2]=2;command_dispatch(s);
        x[0]=s->r->frame.sp+0x20;x[30]=0xa3f4c;halt(s,4,0x9cbe4,0x9cbe4,0);
    }
    x[0]=x[19];x[1]=(unsigned)x[22];x[3]=1;x[30]=0xa3f24;
    halt(s,4,0xa3fc4,0xa3fc4,0);
}
int runtime_worker_reference(const mapper_bus *bus,const thread_svc_frame *initial,worker_result *out)
{
    memset(out,0,sizeof(*out));out->frame=*initial;
    Worker *s=calloc(1,sizeof(*s));if(!s){out->status=4;out->stop=initial->pc;return 4;}
    s->bus=bus;s->r=out;
    if(!setjmp(s->escape)){
        U *x=out->frame.x;
        if(initial->pc==0x94644){
            if(x[30]!=0x94700)halt(s,4,initial->pc,x[30],0);
            out->receiver=x[22];out->thread=x[24];clock_read(s);
            mask_exit_after_clock(s);mask_exit_finish(s);command_return(s);worker_after_command7(s);
        }
        if(initial->pc==0xa3f24){
            out->receiver=x[19];x[0]=0;x[2]=x[19];x[30]=0xa3d64;x[1]=7;
            command_dispatch(s);worker_after_command7(s);
        }
        if(initial->pc!=0x9c254)halt(s,4,initial->pc,0x9c254,0);
        push(s,0x9c254,0x10,29,30);x[29]=out->frame.sp;x[30]=0x9c260;
        if(x[1]!=0xa3d18)halt(s,4,x[1],x[1],0);
        out->receiver=x[0];out->frame.sp-=0xb0;x[1]=x[30];x[30]=0xa3d24;
        for(unsigned i=0;i<5;i++)pair(s,0xa561c+i*4,out->frame.sp+0x50+i*0x10,28-i*2,27-i*2);
        x[30]=x[1];pair(s,0xa3d28,out->frame.sp+0xa0,29,30);x[29]=out->frame.sp+0xa0;
        x[19]=x[0];x[8]=0x9bb28;x[20]=x[0]+8;x[24]=0x48;
        wr(s,0xa3d44,out->frame.sp+0x20,0,8);wr(s,0xa3d44,out->frame.sp+0x28,0,8);
        wr(s,0xa3d48,out->frame.sp+0x30,0,8);wr(s,0xa3d4c,out->frame.sp+0x38,0,8);
        wr(s,0xa3d4c,out->frame.sp+0x40,x[8],8);wr(s,0xa3d50,out->frame.sp+0x48,x[0],8);
        wr(s,0xa3d54,out->frame.sp,x[20],8);x[0]=0;x[2]=x[19];x[30]=0xa3d64;x[1]=7;
        command_dispatch(s);worker_after_command7(s);
    }
    free(s);return out->status;
}
