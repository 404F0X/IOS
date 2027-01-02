/* Actual remaining ordinary NVMe software initialization and signed return. */
#include "sptm_nvme_ring_initialize.h"
#include "sptm_cpu_page_allocate.h"
#include "sptm_io_owner_publish.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    U base,pc,saved_known;
    sptm_boot_allocate_state *s;
    sptm_io_ranges_result *r;
    jmp_buf fault;
} Context;
#define S(off) (h->base+UINT64_C(0x##off))
#define BIT(n) (UINT64_C(1)<<(n))
static void halt(Context*h,unsigned status,U pc,U missing,U width) {
    h->r->status=status;h->r->stop=pc;h->r->missing=missing;h->r->width=width;
    longjmp(h->fault,1);
}
static U reg(Context*h,unsigned n) {
    if(n==31){if(!h->s->sp_known)halt(h,5,h->pc,31,8);return h->s->sp;}
    if(!(h->s->known_mask&BIT(n)))halt(h,5,h->pc,n,8);
    return h->s->x[n];
}
static void set(Context*h,unsigned n,U value) {
    if(n==31){h->s->sp=value;h->s->sp_known=1;}
    else{h->s->x[n]=value;h->s->known_mask|=BIT(n);}
}
static U read_word(Context*h,U address,unsigned n) {
    U value=0;
    if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,address,n,&value))halt(h,1,h->pc,address,n);
    h->r->reads++;return n<8?value&(BIT(n*8)-1):value;
}
static void write_word(Context*h,U address,unsigned n,U value) {
    if(n<8)value&=BIT(n*8)-1;
    if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,n,value))halt(h,2,h->pc,address,n);
    h->r->writes++;
}
static void restore(Context*h,U off,unsigned a,unsigned b) {
    U address=reg(h,31)+off;
    U first=read_word(h,address,8),second=read_word(h,address+8,8);
    set(h,a,first);set(h,b,second);
    U mask=BIT(a)|BIT(b);h->s->known_mask=(h->s->known_mask&~mask)|(h->saved_known&mask);
}
static void compare(Context*h,U a,U b) {
    U value=a-b;
    h->s->nzcv=((value>>63)<<3)|(!value?4:0)|(a>=b?2:0)|(((a^b)&(a^value))>>63);
    h->s->nzcv_known=1;
}
static void execute(Context*h) {
    if(setjmp(h->fault))return;
    for(;;){U next=h->pc+4;
        switch(h->pc-h->base){
        case 0x78710:if(!reg(h,0))next=S(78774);break;
        case 0x78714:set(h,8,read_word(h,reg(h,22)+0x978,8));break;
        case 0x78718:set(h,9,reg(h,0)+reg(h,19));break;
        case 0x7871c:{U address=reg(h,8)+0x120;
            write_word(h,address,8,reg(h,0));write_word(h,address+8,8,reg(h,9));break;}
        case 0x78720:set(h,9,read_word(h,reg(h,8)+0x19,1));break;
        case 0x78724:if(!(uint32_t)reg(h,9))next=S(78738);break;
        case 0x78728:set(h,9,(uint32_t)((uint32_t)reg(h,19)<<1));break;
        case 0x7872c:set(h,9,reg(h,0)+reg(h,9));break;
        case 0x78730:set(h,10,reg(h,9)+reg(h,19));break;
        case 0x78734:{U address=reg(h,8)+0x130;
            write_word(h,address,8,reg(h,9));write_word(h,address+8,8,reg(h,10));break;}
        case 0x78738:set(h,8,read_word(h,reg(h,29)-0x58,8));break;
        case 0x7873c:case 0x78740:break;
        case 0x78744:set(h,9,read_word(h,S(fb40),8));break;
        case 0x78748:compare(h,reg(h,9),reg(h,8));break;
        case 0x7874c:
            if(!h->s->nzcv_known)halt(h,5,h->pc,32,0);
            if(!(h->s->nzcv&4))next=S(78870);
            break;
        case 0x78750:set(h,0,0);break;
        case 0x78754:restore(h,0x110,29,30);break;
        case 0x78758:restore(h,0x100,20,19);break;
        case 0x7875c:restore(h,0xf0,22,21);break;
        case 0x78760:restore(h,0xe0,24,23);break;
        case 0x78764:restore(h,0xd0,26,25);break;
        case 0x78768:restore(h,0xc0,28,27);break;
        case 0x7876c:set(h,31,reg(h,31)+0x120);break;
        case 0x78770:{
            U lr=reg(h,30),target=reg(h,31);h->r->actions++;
            if(!h->bus->action||!h->bus->action(h->bus->opaque,18,h->pc,lr,&target))
                halt(h,3,h->pc,UINT64_C(0xd65f0fff),0);
            if(target!=S(8e570))halt(h,4,target,target,0);
            h->r->stop=target;h->r->value=reg(h,0);h->r->returned=1;return;
        }
        default:halt(h,4,h->pc,h->pc,0);
        }
        h->pc=next;
    }
}
int vm_sptm_nvme_ring_initialize_reference(const mapper_bus*bus,U base,
    const sptm_boot_allocate_state*input,U queue_saved_known_mask,U nvme_saved_known_mask,
    sptm_io_ranges_result*result,sptm_boot_allocate_state*out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    if(input)*out=*input;else memset(out,0,sizeof(*out));
    if(!bus||!input){result->status=4;result->stop=result->missing=base+UINT64_C(0x87334);return 4;}
    sptm_boot_allocate_result allocation;sptm_boot_allocate_state state;
    vm_sptm_cpu_page_allocate(bus,base,out,&allocation,&state);
    *out=state;result->reads=allocation.reads;result->writes=allocation.writes;result->actions=allocation.actions;
    result->pending=allocation.pending;result->value=allocation.value;result->stop=allocation.stop;
    result->missing=allocation.missing;result->width=allocation.width;result->status=allocation.status;
    if(result->status)return(int)result->status;
    if(!allocation.returned||allocation.stop!=base+UINT64_C(0x8d6cc)){
        result->status=4;result->missing=result->stop;return 4;}
    sptm_entry_slot_cpu_map_result child;
    vm_sptm_io_owner_pages_return_reference(bus,base,out,base+UINT64_C(0x78710),queue_saved_known_mask,&child,&state);
    *out=state;result->reads+=child.reads;result->writes+=child.writes;result->actions+=child.actions;
    result->stop=child.stop;result->missing=child.missing;result->width=child.width;result->status=child.status;
    if(result->status)return(int)result->status;
    if(child.stop!=base+UINT64_C(0x78710)){result->status=4;result->missing=child.stop;return 4;}
    Context context={.bus=bus,.base=base,.pc=child.stop,.saved_known=nvme_saved_known_mask,.s=out,.r=result};
    execute(&context);return(int)result->status;
}
