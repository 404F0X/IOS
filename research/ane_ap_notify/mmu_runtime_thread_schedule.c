/* T8132 actual92C70 ->947EC ->92C90 ->92D60, independent state algorithm. */
#include "mmu_runtime_thread_schedule.h"
#include <string.h>
#include <setjmp.h>

/* Reuse the timer and accounting-phase algorithms without export collisions
 * when a caller links this component beside the existing timer module. */
#define runtime_timer_reference schedule_timer_reference_internal
#define timer_accounting_phase schedule_accounting_phase_internal
#define timer_accounting_start schedule_accounting_start_internal
#define timer_accounting_end schedule_accounting_end_internal
#include "mmu_runtime_timer.c"
#undef runtime_timer_reference
#undef timer_accounting_phase
#undef timer_accounting_start
#undef timer_accounting_end
#define bootstrap_scheduler_change schedule_ready_invariant_internal
#define bootstrap_scheduler_pick schedule_pick_invariant_internal
#define bootstrap_scheduler_context schedule_context_decode_internal
#include "bootstrap_scheduler.c"
#undef bootstrap_scheduler_change
#undef bootstrap_scheduler_pick
#undef bootstrap_scheduler_context

typedef struct {
    const mapper_bus *bus;thread_schedule_result *out;jmp_buf escape;U daif;
} Schedule;
static void s_stop(Schedule*s,unsigned status,U pc,U address,U width)
{
    s->out->status=status;s->out->stop=pc;s->out->missing=address;
    s->out->width=width;s->out->daif=s->daif;longjmp(s->escape,1);
}
static U s_read(Schedule*s,U pc,U address,unsigned width)
{
    U value=0;
    if(!s->bus->read||!s->bus->read(s->bus->opaque,pc,address,width,&value))s_stop(s,1,pc,address,width);
    s->out->reads++;return width<8?value&((UINT64_C(1)<<(width*8))-1):value;
}
static void s_write(Schedule*s,U pc,U address,unsigned width,U value)
{
    if(width<8)value&=(UINT64_C(1)<<(width*8))-1;
    if(!s->bus->write||!s->bus->write(s->bus->opaque,pc,address,width,value))s_stop(s,2,pc,address,width);
    s->out->writes++;
}
static U s_action(Schedule*s,unsigned kind,U pc,U operand)
{
    U value=0;
    if(!s->bus->action||!s->bus->action(s->bus->opaque,kind,pc,operand,&value))s_stop(s,3,pc,operand,8);
    s->out->actions++;
    if(kind==MAPPER_MRS&&operand==UINT64_C(0xd53b4228))s->daif=value;
    if(kind==MAPPER_DAIFSET)s->daif|=operand<<6;
    if(kind==MAPPER_DAIFCLR)s->daif&=~(operand<<6);
    return value;
}
static int s_timer_read(void*opaque,U pc,U address,unsigned width,U*value)
{*value=s_read(opaque,pc,address,width);return 1;}
static int s_timer_write(void*opaque,U pc,U address,unsigned width,U value)
{s_write(opaque,pc,address,width,value);return 1;}
static int s_timer_arch(void*opaque,U pc,unsigned reg_id,U*value)
{
    Schedule*s=opaque;
    if(reg_id!=TIMER_CNTPCT_EL0||pc!=0x94644)s_stop(s,4,pc,reg_id,8);
    *value=s_action(s,MAPPER_MRS,pc,UINT64_C(0xd53be028));return 1;
}
static U s_ticks(Schedule*s,U vptr_pc,U slot_pc,U call_pc)
{
    U vt=s_read(s,vptr_pc,0xd9d08,8),fn=s_read(s,slot_pc,vt+0x18,8);
    if(fn!=0x94644)s_stop(s,4,call_pc,fn,0);
    timer_result r;
    int status=schedule_timer_reference_internal(fn,0xd9d08,0,0,0,call_pc+4,s->daif,
        s_timer_read,s_timer_write,s_timer_arch,s,&r);
    s->out->counter_reads+=r.counter_reads;s->daif=r.daif;
    if(status)s_stop(s,status==TIMER_MISSING_ARCH?3:4,r.stop,r.missing,r.missing_size);
    return r.value;
}
static U s_disable(Schedule*s);
static void s_restore(Schedule*s,U enable);
static U s_account_read(void*opaque,U pc,U address,unsigned width)
{return s_read(opaque,pc,address,width);}
static void s_account_write(void*opaque,U pc,U address,unsigned width,U value)
{s_write(opaque,pc,address,width,value);}
static U s_account_ticks(void*opaque,U vptr_pc,U slot_pc,U call_pc)
{return s_ticks(opaque,vptr_pc,slot_pc,call_pc);}
static unsigned s_account_disable(void*opaque){return(unsigned)s_disable(opaque);}
static void s_account_external(void*opaque,U pc,U target,U a,U b)
{(void)a;(void)b;s_stop(opaque,4,pc,target,0);}
static timer_accounting_services s_services(Schedule*s)
{
    timer_accounting_services r={s,s_account_read,s_account_write,s_account_ticks,s_account_disable,s_account_external};
    return r;
}
static void s_phase(Schedule*s,unsigned phase,unsigned require_started)
{timer_accounting_services services=s_services(s);schedule_accounting_phase_internal(&services,phase,require_started);}
static U s_disable(Schedule*s)
{
    U old=s_action(s,MAPPER_MRS,0x9466c,UINT64_C(0xd53b4228));
    (void)s_action(s,MAPPER_DAIFSET,0x94670,2);
    if(!(old&128)&&(s_read(s,0x94684,0xb0380,1)&4)&&s_read(s,0x94690,0x50ab18,8)){
        U now=s_ticks(s,0x946a0,0xa50d8,0xa50dc),object=s_read(s,0x946a8,0x50ab18,8);
        timer_accounting_services services=s_services(s);schedule_accounting_start_internal(&services,object,now);
    }
    return !(old&128);
}
static void s_restore(Schedule*s,U enable)
{
    if(!enable)return;
    if((s_read(s,0x946dc,0xb0380,1)&4)&&s_read(s,0x946e8,0x50ab18,8)){
        U now=s_ticks(s,0x946f8,0xa50d8,0xa50dc);timer_accounting_services services=s_services(s);
        schedule_accounting_end_internal(&services,now);s_phase(s,0,0);
    }
    (void)s_action(s,MAPPER_DAIFCLR,0x94708,2);
}
static U s_lock(Schedule*s)
{
    U enabled=s_disable(s);
    if(s_read(s,0x968b8,0x50ac34,4))return 0x20002;
    s_write(s,0x968d4,0x50ac34,4,enabled+1);return 0;
}
static void s_unlock(Schedule*s)
{
    U token=s_read(s,0x968e0,0x50ac34,4);s_write(s,0x968ec,0x50ac34,4,0);
    s_restore(s,(uint32_t)(token-1));
}
/* Generic A4B74 range close, used by A4F24 for either +0 or +20. The timer's
 * existing end wrapper fixes +20; this caller supplies the actual range. */
static void s_close_range(Schedule*s,U field,U timestamp)
{
    if(!s_read(s,0xa4b74,field,8))return;
    U start=s_read(s,0xa4b84,field,8);s_write(s,0xa4b88,0x50ab09,1,1);
    U total=s_read(s,0xa4b90,field+8,8);
    s_write(s,0xa4b98,field+8,8,total+timestamp-start);
    s_write(s,0xa4b9c,field,8,0);s_write(s,0xa4ba0,0x50ab09,1,0);
}
static void s_pair(Schedule*s,U object,U timestamp,unsigned kind,unsigned increment,unsigned start)
{
    if(!(s_read(s,0xa4f6c,0xb0380,4)&kind))return;
    U previous=s_read(s,0xa4f7c,0x50ab18,8),offset=kind==4?0x20:0;
    if(previous)s_close_range(s,previous+offset,timestamp);
    if(!start)return;
    s_write(s,0xa4f98,object+offset,8,timestamp);
    if(increment){U count=s_read(s,0xa4fa0,object+offset+0x18,8);s_write(s,0xa4fa8,object+offset+0x18,8,count+1);}
}
static U s_event(Schedule*s,U event,unsigned notify,unsigned start)
{
    U flags=s_read(s,0xa4bcc,0xb0380,4);if(!(flags&2))return 0;
    U current=s_read(s,0xa4bd8,0xd9e28,8);if(current==4)return 0;
    if(event-1>4)return 0;
    U previous=s_read(s,0xa4c00,0x50ab20,8),active=s_read(s,0xa4c04,0x50ab08,1);
    int32_t delta=(int32_t)s_read(s,0xa4c14,0xa4ea8+4*(event-1),4);
    U branch=UINT64_C(0xa4c10)+(int64_t)delta,object=0x50ab28;
    if(branch==0xa4c34){object=s_read(s,0xa4c34,current+0xa8,8);(void)s_read(s,0xa4c38,current+0x10,8);}
    else if(branch!=0xa4c64)s_stop(s,4,branch,event,0);
    if(active)s_stop(s,4,0xa4c68,active,0);
    U restore_irq=0,restore_fiq=0;
    if(flags&8){
        restore_irq=s_disable(s);U old=s_action(s,MAPPER_MRS,0xa4e40,UINT64_C(0xd53b4228));
        (void)s_action(s,MAPPER_DAIFSET,0xa4e44,1);restore_fiq=!(old&64);
    }
    U now=s_ticks(s,0xa4ce8,0xa50d8,0xa50dc);s_phase(s,0,1);
    if(previous==3&&!(notify&1))s_stop(s,4,0xa4d24,0,0);
    if((flags&16)&&s_read(s,0xa4d5c,0x50acb0,1)&&!s_read(s,0xa4d64,0x50acb6,1))s_stop(s,4,0xa4d6c,0,0);
    if(flags&128)s_stop(s,4,0xa4e58,flags,0);
    s_pair(s,object,now,2,notify,1);s_pair(s,object,now,4,0,start);
    if(start)s_phase(s,1,0);
    s_write(s,0xa4e18,0x50ab18,8,object);s_write(s,0xa4e1c,0x50ab20,8,event);
    if(flags&8){
        (void)s_action(s,MAPPER_MRS,0xa4e24,UINT64_C(0xd53b4228));
        (void)s_action(s,restore_fiq?MAPPER_DAIFCLR:MAPPER_DAIFSET,restore_fiq?0xa4e30:0xa4e84,1);
        s_restore(s,restore_irq);
    }
    return previous;
}
/* Actual9C49C ->9CB84 timeslice/deadline callback. The interval is read
 * from the current scheduler global; the timer conversion uses this Bus's
 * own vtable and frequency fields through the existing timer algorithm. */
static U s_interval_ticks(Schedule*s,U interval)
{
    U vt=s_read(s,0x9cb9c,0xd9d08,8),target=s_read(s,0xa589c,vt+0x38,8);
    timer_result r;
    int status=schedule_timer_reference_internal(target,0xd9d08,interval,0,0,0x9cbac,s->daif,
        s_timer_read,s_timer_write,s_timer_arch,s,&r);
    s->out->counter_reads+=r.counter_reads;s->daif=r.daif;
    if(status)s_stop(s,status==TIMER_MISSING_ARCH?3:4,r.stop,r.missing,r.missing_size);
    return r.value;
}
static U s_deadline_lock(Schedule*s)
{
    U enabled=s_disable(s);
    if(s_read(s,0x968b8,0x50aac8,4))return 0x20002;
    s_write(s,0x968d4,0x50aac8,4,enabled+1);return 0;
}
static void s_deadline_unlock(Schedule*s,U token)
{
    if(token)return;
    U old=s_read(s,0x968e0,0x50aac8,4);s_write(s,0x968ec,0x50aac8,4,0);
    s_restore(s,(uint32_t)(old-1));
}
static void s_deadline_enable(Schedule*s)
{
    U vt=s_read(s,0xa53e8,0xda328,8),target=s_read(s,0xa53f4,vt,8);
    if(target!=0x94358)s_stop(s,4,0xa53fc,target,0);
    /* Actual94370/94440: command3E with X2=1 returns at944B4.
     * It does not write CNTP_CTL or infer any interrupt status. */
}
static U s_timer_convert(Schedule*s,U entry,U object,U value,U return_pc)
{
    timer_result r;int status=schedule_timer_reference_internal(entry,object,value,0,0,return_pc,s->daif,
        s_timer_read,s_timer_write,s_timer_arch,s,&r);
    s->out->counter_reads+=r.counter_reads;s->daif=r.daif;
    if(status)s_stop(s,status==TIMER_MISSING_ARCH?3:4,r.stop,r.missing,r.missing_size);
    return r.value;
}
static U s_arch_timer_convert(Schedule*s,U entry,U object,U value)
{
    if(entry!=0x945ac)s_stop(s,4,0x9ca70,entry,0);
    U ratio=s_read(s,0x945ac,object+0x30,4);
    if(ratio)return ratio*value;
    U hz=s_read(s,0x945bc,object+0x2c,4);
    return (hz*value+999999)/1000000;
}
static void s_arch_timer_arm(Schedule*s,U entry,U object,U interval)
{
    if(entry!=0x944c8)s_stop(s,4,0x9ca18,entry,0);
    U requested=interval>1?interval:1,part=requested<UINT32_C(0x7fffffff)?requested:UINT32_C(0x7fffffff);
    U remainder=requested-part;unsigned enabled=(unsigned)s_disable(s);
    s_write(s,0x944f8,object+0x48,8,remainder);
    (void)s_action(s,MAPPER_MSR,0x944fc,UINT32_C(0x7fffffff));
    (void)s_action(s,MAPPER_DSB,0x94500,0xf);
    (void)s_action(s,MAPPER_MSR,0x94508,1);
    (void)s_action(s,MAPPER_DSB,0x9450c,0xf);
    (void)s_action(s,MAPPER_MSR,0x94510,part);
    (void)s_action(s,MAPPER_DSB,0x94514,0xf);
    s_restore(s,enabled);
}
static void s_deadline_program(Schedule*s,U object,U now)
{
    U configured=s_read(s,0x9c980,0x50ac2c,1),same;
    if(configured==1){same=!!s_read(s,0x9c9a8,0x50ac2d,1);}
    else{
        U vt=s_read(s,0x9ca1c,0xda328,8),target=s_read(s,0x9ca28,vt+0x18,8);
        if(target!=0x944c0)s_stop(s,4,0x9ca34,target,0);
        s_write(s,0x944c0,0xda360,8,0x9ca84);s_write(s,0x944c0,0xda368,8,0);
        vt=s_read(s,0x9ca38,0xd9d08,8);target=s_read(s,0x9ca44,vt+0x38,8);
        s_write(s,0x9ca54,0x50ac2c,1,1);
        U ticks=s_timer_convert(s,target,0xd9d08,1,0x9ca5c);
        vt=s_read(s,0x9ca5c,0xda328,8);target=s_read(s,0x9ca68,vt+0x40,8);
        U arch_ticks=s_arch_timer_convert(s,target,0xda328,1);same=ticks==arch_ticks;
        s_write(s,0x9ca7c,0x50ac2d,1,same);
    }
    U deadline=s_read(s,0x9c9b4,object+0x10,8),interval=deadline>=now?deadline-now:0;
    if(!same&&deadline>now){
        U vt=s_read(s,0xa552c,0xd9d08,8),target=s_read(s,0x9c9d0,vt+0x30,8);
        (void)s_timer_convert(s,target,0xd9d08,interval,0x9c9d8);
        s_stop(s,4,0x9e098,0x9e098,0);
    }
    U vt=s_read(s,0x9c9fc,0xda328,8),target=s_read(s,0x9ca08,vt+0x20,8);
    s_arch_timer_arm(s,target,0xda328,interval);
}
static void s_deadline_insert(Schedule*s,U object,unsigned program)
{
    U head=s_read(s,0x9c870,0xda248,8),deadline=s_read(s,0x9c874,object+0x10,8);
    U cursor=head,before=0;
    while(cursor){
        U node=cursor;cursor=s_read(s,0x9c898,node,8);
        if(node==object){
            U next=s_read(s,0x9c8b8,object,8),previous=s_read(s,0x9c8b8,object+8,8);
            s_write(s,0x9c8c4,(next?next:0xda248)+8,8,previous);
            previous=s_read(s,0x9c8c8,object+8,8);s_write(s,0x9c8cc,previous,8,next);
        }else if(!before){
            U other=s_read(s,0x9c8a8,node+0x10,8);if(deadline<other)before=node;
        }
    }
    U link,previous;
    if(before){link=before+8;previous=s_read(s,0x9c8dc,link,8);
        s_write(s,0x9c8e0,object,8,before);s_write(s,0x9c8e0,object+8,8,previous);
    }else{link=0xda250;previous=s_read(s,0x9c8f0,link,8);
        s_write(s,0x9c8f4,object,8,0);s_write(s,0x9c8f4,object+8,8,previous);}
    previous=s_read(s,0x9c8f8,link,8);s_write(s,0x9c8fc,previous,8,object);s_write(s,0x9c900,link,8,object);
    if(!head)s_deadline_enable(s);
    if(program&&s_read(s,0x9c920,0xda248,8)==object){
        U now=s_ticks(s,0x9c934,0xa50d8,0xa50dc);
        s_deadline_program(s,object,now);
    }
}
static void s_deadline_callback(Schedule*s)
{
    U interval=s_read(s,0x9c4a0,0x50ac38,4),ticks=s_interval_ticks(s,interval);
    U token=s_deadline_lock(s),now=s_ticks(s,0x9cbb4,0xa50d8,0xa50dc);
    s_write(s,0x9cbd0,0xd9e40,8,now+ticks);s_write(s,0x9cbd0,0xd9e48,8,0);
    s_deadline_insert(s,0xd9e30,1);s_deadline_unlock(s,token);
}
static U s_selector(Schedule*s)
{
    U token=s_lock(s);(void)s_event(s,2,1,1);
    (void)s_action(s,MAPPER_DAIFCLR,0x94818,4);
    U changed=0,context=0;
    if(s_read(s,0x9481c,0x50ac28,1)){
        U mask=s_read(s,0x9482c,0x50a5a8,8),current=s_read(s,0x94830,0xd9e28,8);
        s->out->previous_thread=current;
        if(s_read(s,0x94838,current+0x2a,1)){
            s_write(s,0x94844,0x50ac2b,1,1);if(!mask)goto selected;
        }
        int priority=-1;for(int p=63;p>=0;--p)if(mask&(UINT64_C(1)<<p)){priority=p;break;}
        U next=s_read(s,0x94868,0x50a5b8+16*((unsigned)priority&255),8);
        if(next!=current){
            context=s_read(s,0x94874,next+0x48,8);s_write(s,0x9487c,0x50ac2b,1,1);
            current=next;s_write(s,0x94884,0xd9e28,8,next);
        }
        s->out->selected_thread=current;s->out->selected_context=context;
        if(s_read(s,0x94898,0x50ac2b,1)&&!s_read(s,0x948a0,current+0x2a,1)){
            s_write(s,0x94900,0x50ac2b,1,0);
            U callback=s_read(s,0x94904,0x50ac68,8);
            if(callback&&s_read(s,0x9490c,current+0x2b,1)==1){
                if(callback!=0x9c49c)s_stop(s,4,0x94918,callback,0);
                s_deadline_callback(s);
            }
        }
        if(context){
            (void)s_action(s,MAPPER_MSR,0x948ac,context);
            U live=s_read(s,0x948b0,0xd9e28,8),id=s_read(s,0x948b8,live+0x10,8);
            (void)s_action(s,MAPPER_MSR,0x948bc,id);changed=1;
        }
selected:s_write(s,0x948cc,0x50ac28,1,0);
    }
    (void)s_event(s,1,(unsigned)changed,1);
    if(!token)s_unlock(s);
    s->out->selector_changed=changed;return changed;
}
static void s_context_read(Schedule*s,unsigned char *buffer,U context,U offset,U pc,unsigned length)
{
    for(unsigned i=0;i<length;i+=8){U value=s_read(s,pc,context+offset+i,8);memcpy(buffer+offset+i,&value,8);}
}
static U s_buffer_word(const unsigned char*buffer,U offset)
{U value;memcpy(&value,buffer+offset,8);return value;}
int runtime_thread_schedule_reference(const mapper_bus*bus,const thread_schedule_frame*input,U daif,thread_schedule_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->daif=daif;
    if(!bus||!input){out->status=4;out->stop=0x92c70;return 4;}
    out->frame=*input;Schedule state={.bus=bus,.out=out,.daif=daif},*s=&state;
    if(setjmp(s->escape))return(int)out->status;
    if(input->pc!=0x92c70||(daif&~UINT64_C(0x3c0)))s_stop(s,4,input->pc,daif,0);
    if(input->x[19]!=0x15)s_stop(s,4,0x92c84,0x95650,0);
    (void)s_selector(s);
    U mode=input->x[20];if(mode)s_stop(s,4,0x92c98,input->sp,0);
    U context=s_action(s,MAPPER_MRS,0x92c90,UINT64_C(0xd53bd061));
    unsigned char buffer[0x348]={0};U system[6];
    s_context_read(s,buffer,context,0x110,0x92ca0,8);
    (void)s_action(s,MAPPER_MSR,0x92ca4,s_buffer_word(buffer,0x110));
    for(unsigned pair=0;pair<16;pair++)s_context_read(s,buffer,context,0x308-32*pair,0x92cac+4*pair,32);
    s_context_read(s,buffer,context,0x118,0x92cec,16);
    (void)s_action(s,MAPPER_MSR,0x92cf0,s_buffer_word(buffer,0x120));
    (void)s_action(s,MAPPER_MSR,0x92cf4,s_buffer_word(buffer,0x118));
    s_context_read(s,buffer,context,0x100,0x92cfc,16);
    (void)s_action(s,MAPPER_MSR,0x92d00,s_buffer_word(buffer,0x100));
    (void)s_action(s,MAPPER_MSR,0x92d04,s_buffer_word(buffer,0x108));
    s_context_read(s,buffer,context,0xf0,0x92d08,16);
    (void)s_action(s,MAPPER_MSR,0x92d14,s_buffer_word(buffer,0xf8));
    for(unsigned pair=0;pair<12;pair++)s_context_read(s,buffer,context,0xe0-16*pair,0x92d18+4*pair,16);
    s_context_read(s,buffer,context,0x20,0x92d4c,16);
    s_context_read(s,buffer,context,0x10,0x92d50,16);
    s_context_read(s,buffer,context,0x00,0x92d54,16);
    schedule_context_decode_internal(buffer,out->frame.x,out->frame.q,system);
    out->frame.sp=input->sp;out->frame.pc=0x92d60;out->frame.nzcv=6; /* actual CMP mode0,#0 */
    out->stop=0x92d60;out->daif=s->daif;out->completed=1;return 0;
}
