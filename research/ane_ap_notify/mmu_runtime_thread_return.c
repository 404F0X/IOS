/* Real scheduler-lock release and saved System Thread factory return.
 * Accounting arithmetic is the existing shared readable C, not a saved
 * target write list. Register/stack adapters preserve its original callers.
 */
#include "mmu_runtime_thread_return.h"
#include "mmu_runtime_timer.h"
#include "mmu_runtime_timer_accounting.h"
#include <setjmp.h>
#include <string.h>
typedef uint64_t W;
typedef struct {
    thread_return_read read;thread_return_write write;mapper_action_fn action;
    void *opaque;thread_return_result *out;jmp_buf escape;
} Return;
#define F(c) ((c)->out->frame)
#define X(c,n) (F(c).x[n])
static void halt(Return*c,unsigned status,W pc,W missing,W width)
{
    c->out->status=status;F(c).pc=pc;c->out->missing=missing;c->out->width=width;
    longjmp(c->escape,1);
}
static void read_bytes(Return*c,W pc,W address,unsigned width,unsigned char*data)
{
    F(c).pc=pc;
    if(!c->read(c->opaque,pc,address,width,data))halt(c,1,pc,address,width);
    c->out->reads++;
}
static W get(Return*c,W pc,W address,unsigned width)
{
    unsigned char data[8];W result=0;
    read_bytes(c,pc,address,width,data);
    for(unsigned i=0;i<width;i++)result|=(W)data[i]<<(i*8);
    return result;
}
static void write_bytes(Return*c,W pc,W address,unsigned width,const unsigned char*data)
{
    F(c).pc=pc;
    if(!c->write(c->opaque,pc,address,width,data))halt(c,2,pc,address,width);
    c->out->writes++;
}
static void put(Return*c,W pc,W address,unsigned width,W value)
{
    unsigned char data[8];for(unsigned i=0;i<width;i++)data[i]=(unsigned char)(value>>(i*8));
    write_bytes(c,pc,address,width,data);
}
static void stp(Return*c,W pc,unsigned a,unsigned b,W offset,W decrement)
{
    W address=F(c).sp-decrement+offset;unsigned char data[16];
    for(unsigned i=0;i<8;i++){data[i]=(unsigned char)(X(c,a)>>(8*i));data[i+8]=(unsigned char)(X(c,b)>>(8*i));}
    write_bytes(c,pc,address,16,data);F(c).sp-=decrement;
}
static void ldp(Return*c,W pc,unsigned a,unsigned b,W offset,W increment)
{
    unsigned char data[16];read_bytes(c,pc,F(c).sp+offset,16,data);W low=0,high=0;
    for(unsigned i=0;i<8;i++){low|=(W)data[i]<<(8*i);high|=(W)data[i+8]<<(8*i);}
    X(c,a)=low;X(c,b)=high;F(c).sp+=increment;
}
static W architecture(Return*c,unsigned kind,W pc,W operand)
{
    W result=0;F(c).pc=pc;
    if(!c->action||!c->action(c->opaque,kind,pc,operand,&result))halt(c,3,pc,operand,8);
    c->out->actions++;
    if(kind==MAPPER_DAIFSET)c->out->daif|=operand<<6;
    if(kind==MAPPER_DAIFCLR)c->out->daif&=~(operand<<6);
    return result;
}
static void cmp32(Return*c,uint32_t left,uint32_t right)
{
    uint32_t result=left-right;
    F(c).nzcv=((W)(result>>31)<<3)|((W)(result==0)<<2)|((W)(left>=right)<<1)|
        (((left^right)&(left^result))>>31);
}
/* Existing timer algorithm supplies the adjusted clock, with architectural
 * reads routed to this same bank/finite observation plan. */
static int clock_read(void*host,W pc,W address,unsigned width,W*value)
{
    Return*c=host;*value=get(c,pc,address,width);
    if(pc==0x94648)X(c,9)=*value;
    if(pc==0x9464c)X(c,10)=*value;
    return 1;
}
static int clock_write(void*host,W pc,W address,unsigned width,W value)
{put(host,pc,address,width,value);return 1;}
static int clock_arch(void*host,W pc,unsigned reg,W*value)
{
    Return*c=host;
    if(reg!=TIMER_CNTPCT_EL0||pc!=0x94644)halt(c,4,pc,reg,8);
    *value=architecture(c,MAPPER_MRS,pc,UINT64_C(0xd53be028));X(c,8)=*value;return 1;
}
static void clock_ticks(Return*c)
{
    X(c,8)=get(c,0xa50d8,X(c,8)+0x18,8);
    if(X(c,8)!=0x94644)halt(c,4,0xa50dc,X(c,8),0);
    timer_result timer;
    runtime_timer_reference(0x94644,X(c,0),X(c,1),X(c,2),X(c,3),X(c,30),c->out->daif,
        clock_read,clock_write,clock_arch,c,&timer);
    if(timer.status)halt(c,timer.status,timer.stop,timer.missing,timer.missing_size);
    cmp32(c,(uint32_t)X(c,9),0);
    X(c,9)=X(c,9)?0-X(c,10):X(c,10);X(c,0)=timer.value;
}
static void disable_irq(Return*c)
{
    stp(c,0x94660,20,19,0,0x20);stp(c,0x94664,29,30,0x10,0);X(c,29)=F(c).sp+0x10;
    X(c,8)=architecture(c,MAPPER_MRS,0x9466c,UINT64_C(0xd53b4228));c->out->daif=X(c,8);
    (void)architecture(c,MAPPER_DAIFSET,0x94670,2);X(c,19)=X(c,8)&0x80;
    if(!(X(c,8)&0x80))halt(c,4,0x9467c,0x9467c,0);
    ldp(c,0x946b0,29,30,0x10,0);X(c,8)=X(c,19)>>7;
    ldp(c,0x946b8,20,19,0,0x20);X(c,0)=(uint32_t)X(c,8)^1;
}
static void lock_take(Return*c)
{
    X(c,0)=0x50ac34;
    stp(c,0x968a4,20,19,0,0x20);stp(c,0x968a8,29,30,0x10,0);
    X(c,29)=F(c).sp+0x10;X(c,19)=X(c,0);X(c,30)=0x968b8;disable_irq(c);
    X(c,9)=get(c,0x968b8,X(c,19),4);
    if(X(c,9))X(c,0)=0x20002;
    else{X(c,8)=(uint32_t)X(c,0);X(c,0)=0;X(c,8)=(uint32_t)(X(c,8)+1);put(c,0x968d4,X(c,19),4,X(c,8));}
    ldp(c,0x968d8,29,30,0x10,0);ldp(c,0xa5068,20,19,0,0x20);
}
static W accounting_read(void*host,W pc,W address,unsigned width)
{
    Return*c=host;W value=get(c,pc,address,width);
    if(pc==0xa57f0){X(c,8)=value;X(c,1)=X(c,0);X(c,0)=value+0x20;X(c,30)=0xa5800;}
    if(pc==0xa4b74){X(c,8)=value;if(value){X(c,9)=0x50a000;X(c,10)=1;}}
    if(pc==0xa4b84)X(c,8)=value;
    if(pc==0xa4b90)X(c,10)=value;
    if(pc==0xa4ab0)X(c,8)=value;
    if(pc==0xa4ac0){X(c,8)=0x50acb1;X(c,9)=value;}
    if(pc==0xa4ac8)X(c,9)=value;
    if(pc==0xa4ad0){X(c,8)=value;X(c,20)=(uint32_t)X(c,0);cmp32(c,(uint32_t)value,(uint32_t)X(c,0));}
    return value;
}
static void accounting_write(void*host,W pc,W address,unsigned width,W value)
{
    Return*c=host;
    if(pc==0xa4b98)X(c,10)=value;
    put(c,pc,address,width,value);
    if(pc==0xa4b88)X(c,8)=X(c,1)-X(c,8);
}
static W accounting_ticks(void*host,W a,W b,W d)
{(void)a;(void)b;halt(host,4,d,d,0);return 0;}
static unsigned accounting_disable(void*host)
{halt(host,4,0xa4ae8,0xa4ae8,0);return 0;}
static void accounting_external(void*host,W pc,W target,W a,W b)
{(void)a;(void)b;halt(host,4,pc,target,0);}
static timer_accounting_services services(Return*c)
{timer_accounting_services s={c,accounting_read,accounting_write,accounting_ticks,accounting_disable,accounting_external};return s;}
static void restore_irq(Return*c)
{
    if(!(uint32_t)X(c,0))return;
    stp(c,0x946c8,20,19,0,0x20);stp(c,0x946cc,29,30,0x10,0);X(c,29)=F(c).sp+0x10;
    X(c,8)=0xb0380;X(c,8)=get(c,0x946dc,X(c,8),1);
    if(X(c,8)&4){
        X(c,19)=0x50a000;X(c,8)=get(c,0x946e8,X(c,19)+0xb18,8);
        if(X(c,8)){
            X(c,0)=0xd9d08;X(c,8)=get(c,0x946f8,X(c,0),8);X(c,30)=0x94700;clock_ticks(c);
            X(c,30)=0x94704;
            put(c,0xa57ec,F(c).sp-0x10,8,X(c,30));F(c).sp-=0x10;
            timer_accounting_services s=services(c);timer_accounting_end(&s,X(c,0));
            X(c,0)=X(c,8);X(c,0)=0;X(c,1)=0;
            X(c,30)=get(c,0xa5808,F(c).sp,8);F(c).sp+=0x10;
            X(c,30)=0x94708;
            stp(c,0xa4a98,22,21,0,0x30);stp(c,0xa4a9c,20,19,0x10,0);stp(c,0xa4aa0,29,30,0x20,0);
            X(c,29)=F(c).sp+0x20;X(c,8)=0xb0380;
            timer_accounting_phase(&s,(uint32_t)X(c,0),(uint32_t)X(c,1));
            ldp(c,0xa4ae0,29,30,0x20,0);ldp(c,0xa510c,20,19,0x10,0);ldp(c,0xa5110,22,21,0,0x30);
        }
    }
    (void)architecture(c,MAPPER_DAIFCLR,0x94708,2);
    ldp(c,0x9470c,29,30,0x10,0);ldp(c,0x94710,20,19,0,0x20);
}
static void lock_drop(Return*c)
{
    X(c,0)=(uint32_t)X(c,20);X(c,8)=0x50ac34;X(c,1)=(uint32_t)X(c,0);X(c,0)=X(c,8);
    if((uint32_t)X(c,1))return;
    X(c,9)=get(c,0x968e0,X(c,0),4);X(c,8)=X(c,0);X(c,0)=(uint32_t)(X(c,9)-1);
    put(c,0x968ec,X(c,8),4,0);restore_irq(c);
}
int runtime_thread_return_reference(const thread_return_frame*initial,W daif,
    thread_return_read read,thread_return_write write,mapper_action_fn action,void*opaque,thread_return_result*out)
{
    memset(out,0,sizeof(*out));if(!initial||!read||!write)return(out->status=4);
    out->frame=*initial;out->daif=daif;
    Return state={.read=read,.write=write,.action=action,.opaque=opaque,.out=out},*c=&state;
    if(setjmp(c->escape))return(int)out->status;
    if(F(c).pc!=0x9b768)halt(c,4,F(c).pc,F(c).pc,0);
    X(c,30)=0x9b76c;lock_take(c);X(c,20)=(uint32_t)X(c,0);
    if((uint32_t)X(c,21)){
        X(c,21)=0xd9000;X(c,8)=get(c,0x9b778,X(c,22)+0xe28,8);
        X(c,8)=get(c,0x9b77c,X(c,8)+0x2a,1);
        if((uint32_t)X(c,8))halt(c,4,0x9b784,0x9b784,0);
    }
    X(c,30)=0x9b7cc;lock_drop(c);X(c,0)=(uint32_t)X(c,19);
    ldp(c,0x9b7d0,29,30,0x50,0);ldp(c,0x9b7d4,20,19,0x40,0);
    ldp(c,0x9b7d8,22,21,0x30,0);ldp(c,0x9b7dc,24,23,0x20,0);F(c).sp+=0x60;
    restore_irq(c);
    if(X(c,30)!=0x9b5f0)halt(c,4,0x94714,X(c,30),0);
    ldp(c,0x9b450,29,30,0x60,0);X(c,0)=X(c,19);
    ldp(c,0xa514c,20,19,0x50,0);ldp(c,0xa5150,22,21,0x40,0);
    ldp(c,0xa5154,24,23,0x30,0);ldp(c,0xa5158,26,25,0x20,0);
    ldp(c,0xa515c,28,27,0x10,0);F(c).sp+=0x70;
    if(X(c,30)!=0x9b21c)halt(c,4,0xa5164,X(c,30),0);
    ldp(c,0x9b21c,29,30,0x10,0);F(c).sp+=0x20;F(c).pc=X(c,30);
    out->returned=1;return 0;
}
