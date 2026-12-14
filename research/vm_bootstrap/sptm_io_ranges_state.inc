/* Fixed target-word state continuation. The recovered instruction arms are
 * appended below; this is independent of the established raw-array API. */
#include "sptm_boot_regions.h"

typedef struct { U expected, sp, known, entry; } IOFrame;
typedef struct {
    const mapper_bus *up;
    mapper_bus strings;
    U base, pc, entry, boundary;
    sptm_boot_allocate_state *s;
    sptm_io_ranges_result *r;
    IOFrame frames[96];
    unsigned depth, q0_zero, string_actions, string_pac;
    jmp_buf escape;
} IOH;
#define IO_S(off) (h->base + UINT64_C(0x##off))
#define IO_BIT(n) (UINT64_C(1) << (n))

static void io_halt(IOH*h,unsigned status,U pc,U missing,U width) {
    h->r->status=status;h->r->stop=pc;h->r->missing=missing;h->r->width=width;
    longjmp(h->escape,1);
}
static U io_reg(IOH*h,unsigned n) {
    if(n==31){if(!h->s->sp_known)io_halt(h,5,h->pc,31,8);return h->s->sp;}
    if(!(h->s->known_mask&IO_BIT(n)))io_halt(h,5,h->pc,n,8);
    return h->s->x[n];
}
static void io_set(IOH*h,unsigned n,U value) {
    if(n==31){h->s->sp=value;h->s->sp_known=1;return;}
    h->s->x[n]=value;h->s->known_mask|=IO_BIT(n);
}
static void io_move(IOH*h,unsigned to,unsigned from,unsigned bits) {
    U value=from==31?io_reg(h,31):h->s->x[from];
    unsigned known=from==31?h->s->sp_known:(unsigned)(h->s->known_mask>>from&1);
    io_set(h,to,bits==32?(uint32_t)value:value);
    if(!known&&to<31)h->s->known_mask&=~IO_BIT(to);
}
static U io_read(IOH*h,U a,unsigned n) {
    U value=0;
    if(!h->up->read||!h->up->read(h->up->opaque,h->pc,a,n,&value))io_halt(h,1,h->pc,a,n);
    h->r->reads++;
    value=n<8?value&((IO_BIT(8*n))-1):value;
    if(a==IO_S(59138)&&n==4)h->r->io_count=value;
    return value;
}
static void io_write(IOH*h,U a,unsigned n,U value) {
    if(n<8)value&=IO_BIT(8*n)-1;
    if(!h->up->write||!h->up->write(h->up->opaque,h->pc,a,n,value))io_halt(h,2,h->pc,a,n);
    h->r->writes++;
    if(a==IO_S(59138)&&n==4)h->r->io_count=value;
    if(a==IO_S(59130)&&n==8)h->r->io_ranges=value;
}
static U io_action(IOH*h,unsigned kind,U word,U operand,U modifier) {
    U value=modifier;h->r->actions++;
    if(!h->up->action||!h->up->action(h->up->opaque,kind,h->pc,operand,&value))
        io_halt(h,3,h->pc,word,0);
    return value;
}
static U io_sub(IOH*h,U a,U b,unsigned bits) {
    U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX;unsigned sign=bits-1;
    a&=mask;b&=mask;U value=(a-b)&mask;
    h->s->nzcv=((value>>sign)<<3)|(!value?4:0)|(a>=b?2:0)|((((a^b)&(a^value))>>sign)&1);
    h->s->nzcv_known=1;return value;
}
static U io_add(IOH*h,U a,U b,unsigned bits) {
    U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX;unsigned sign=bits-1;
    a&=mask;b&=mask;U value=(a+b)&mask;
    h->s->nzcv=((value>>sign)<<3)|(!value?4:0)|(value<a?2:0)|(((~(a^b)&(a^value))>>sign)&1);
    h->s->nzcv_known=1;return value;
}
static unsigned io_cond(IOH*h,unsigned condition) {
    if(!h->s->nzcv_known)io_halt(h,5,h->pc,32,0);
    unsigned f=(unsigned)h->s->nzcv;
    switch(condition){case 0:return(f>>2)&1;case 1:return!(f&4);
    case 2:return(f>>1)&1;case 3:return!(f&2);case 8:return(f&6)==2;
    case 9:return(f&6)!=2;default:io_halt(h,4,h->pc,condition,0);return 0;}
}
static void io_logic(IOH*h,U value,unsigned bits) {
    if(bits==32)value=(uint32_t)value;
    h->s->nzcv=((value>>(bits-1))<<3)|(!value?4:0);h->s->nzcv_known=1;
}
static void io_pair_load(IOH*h,U a,unsigned first,unsigned second,int restore) {
    U one=io_read(h,a,8),two=io_read(h,a+8,8);
    io_set(h,first,one);io_set(h,second,two);
    if(restore){
        if(!h->depth)io_halt(h,4,h->pc,h->pc,0);
        U mask=IO_BIT(first)|IO_BIT(second),known=h->frames[h->depth-1].known;
        h->s->known_mask=(h->s->known_mask&~mask)|(known&mask);
    }
}
static void io_pair_spill(IOH*h,U a,unsigned first,unsigned second) {
    io_write(h,a,8,h->s->x[first]);io_write(h,a+8,8,h->s->x[second]);
}
static void io_pac(IOH*h) {
    U lr=io_reg(h,30),sp=io_reg(h,31);
    if(h->depth==96)io_halt(h,4,h->pc,h->pc,96);
    U signed_lr=io_action(h,17,UINT64_C(0xd503237f),lr,sp);
    h->frames[h->depth++]=(IOFrame){lr,sp,h->s->known_mask,h->pc};
    io_set(h,30,signed_lr);
}
static U io_ret(IOH*h) {
    if(!h->depth)io_halt(h,4,h->pc,h->pc,0);
    IOFrame *frame=&h->frames[h->depth-1];
    U next=io_action(h,18,UINT64_C(0xd65f0fff),io_reg(h,30),io_reg(h,31));
    if(next!=frame->expected||h->s->sp!=frame->sp)io_halt(h,4,next,next,0);
    h->depth--;return next;
}
static void io_pending(IOH*h,U target,unsigned mask) {
    for(unsigned i=0;i<8;i++)if(mask&(1U<<i))(void)io_reg(h,i);
    service_table_call *call=&h->r->pending;
    *call=(service_table_call){.pc=h->pc,.target=target,.return_pc=h->pc+4,.defined_argument_mask=mask};
    memcpy(call->arguments,h->s->x,sizeof(call->arguments));io_set(h,30,h->pc+4);
    h->r->value=h->s->x[0];io_halt(h,4,target,target,0);
}
static int io_strings_read(void*opaque,U pc,U a,unsigned n,U*v) {
    IOH*h=opaque;return h->up->read&&h->up->read(h->up->opaque,pc,a,n,v);
}
static int io_strings_write(void*opaque,U pc,U a,unsigned n,U value) {
    IOH*h=opaque;return h->up->write&&h->up->write(h->up->opaque,pc,a,n,value);
}
static int io_strings_action(void*opaque,unsigned kind,U pc,U operand,U*value) {
    IOH*h=opaque;h->string_actions++;
    int ok=h->up->action&&h->up->action(h->up->opaque,kind,pc,operand,value);
    if(ok&&kind==17){h->string_pac=1;io_set(h,30,*value);}
    if(ok&&kind==18)io_set(h,30,operand);
    return ok;
}
static void io_strings(IOH*h) {
    (void)io_reg(h,0);(void)io_reg(h,1);U ret=io_reg(h,30),sp=io_reg(h,31);
    h->string_actions=h->string_pac=0;
    sptm_debug_header_result result;
    vm_sptm_debug_header_at_reference(&h->strings,h->base,IO_S(6dc94),h->s->x,sp,ret,8,0,0,&result);
    h->r->reads+=result.reads;h->r->writes+=result.writes;h->r->actions+=h->string_actions;
    if(h->string_pac){h->s->known_mask&=~UINT64_C(0x3ffff);h->s->nzcv_known=0;}
    if(result.status||!result.returned||result.stop!=ret){
        h->r->pending=result.pending;
        io_halt(h,result.status?result.status:4,result.stop,result.missing,result.width);
    }
    io_set(h,0,result.value);
}

/* 722F4 walks a flat, depth-first ADT. Each recursive call owns the real
 * signed LR and saved registers in its 0x60-byte stack frame. The cursor
 * argument is shared by the subtree, including unsuccessful children. */
static void io_check_cursor(IOH *h, U pc, U cursor) {
    io_sub(h, io_reg(h, 8), cursor, 64);
    if (io_cond(h, 9))
        io_sub(h, io_reg(h, 9), cursor, 64);
    else
        h->s->nzcv = 0;
    if (io_cond(h, 3))
        io_halt(h, 4, IO_S(7243c), IO_S(79418), 0);
    h->pc = pc + 12;
}

static void io_find_arm_io(IOH *h) {
    h->pc = IO_S(722f4);
    io_pac(h);
    U sp = io_reg(h, 31) - 0x60;
    io_set(h, 31, sp);
    for (unsigned i = 0; i < 6; i++) {
        h->pc = IO_S(722f8) + i * 4;
        unsigned first = i == 5 ? 29 : 28 - 2 * i;
        io_pair_spill(h, sp + i * 16, first, i == 5 ? 30 : first - 1);
    }
    io_set(h, 29, sp + 0x50);
    h->pc = IO_S(72314);
    io_set(h, 25, io_read(h, io_reg(h, 1), 8));
    io_set(h, 26, io_reg(h, 25) + 8);
    h->pc = IO_S(7231c);
    io_pair_load(h, io_reg(h, 0), 8, 9, 0);
    io_set(h, 9, io_reg(h, 9) + io_reg(h, 8));
    io_check_cursor(h, IO_S(72324), io_reg(h, 26));
    io_set(h, 8, io_read(h, io_reg(h, 25), 4));
    if (!io_reg(h, 8))
        goto absent;
    io_move(h, 20, 2, 64);
    io_move(h, 21, 1, 64);
    io_move(h, 19, 0, 64);
    io_set(h, 27, 0);
    h->pc = IO_S(72348);
    io_write(h, io_reg(h, 1), 8, io_reg(h, 26));
    io_set(h, 22, IO_S(9a4f));
    io_set(h, 23, IO_S(e1e9));
    do {
        h->pc = IO_S(72370);
        io_set(h, 24, io_read(h, io_reg(h, 21), 8));
        h->pc = IO_S(72374);
        io_pair_load(h, io_reg(h, 19), 8, 9, 0);
        io_set(h, 9, io_reg(h, 9) + io_reg(h, 8));
        io_check_cursor(h, IO_S(7237c), io_reg(h, 24));
        U length = io_read(h, io_reg(h, 24) + 0x20, 4);
        U rounded = (uint32_t)(length + 3) & UINT32_C(0xfffffffc);
        io_set(h, 8, io_reg(h, 24) + 0x24 + rounded);
        h->pc = IO_S(7239c);
        io_write(h, io_reg(h, 21), 8, io_reg(h, 8));
        io_move(h, 0, 24, 64);
        io_move(h, 1, 22, 64);
        h->pc = IO_S(723a8);
        io_set(h, 30, IO_S(723ac));
        io_strings(h);
        if (!(uint32_t)io_reg(h, 0)) {
            io_set(h, 0, io_reg(h, 24) + 0x24);
            io_move(h, 1, 23, 64);
            h->pc = IO_S(723b8);
            io_set(h, 30, IO_S(723bc));
            io_strings(h);
            if (!(uint32_t)io_reg(h, 0)) {
                h->pc = IO_S(723c0);
                io_write(h, io_reg(h, 20), 8, io_reg(h, 25));
                h->pc = IO_S(723c4);
                io_set(h, 8, io_read(h, io_reg(h, 19), 8));
                io_sub(h, io_reg(h, 8), io_reg(h, 26), 64);
                if (io_cond(h, 8))
                    io_halt(h, 4, IO_S(7243c), IO_S(79418), 0);
                h->pc = IO_S(723d0);
                io_set(h, 9, io_read(h, io_reg(h, 19) + 8, 8));
                io_set(h, 8, io_reg(h, 9) + io_reg(h, 8));
                io_sub(h, io_reg(h, 8), io_reg(h, 26), 64);
                if (io_cond(h, 3))
                    io_halt(h, 4, IO_S(7243c), IO_S(79418), 0);
                io_set(h, 0, 1);
                goto restore;
            }
        }
        io_set(h, 27, (uint32_t)(io_reg(h, 27) + 1));
        h->pc = IO_S(72364);
        io_set(h, 8, io_read(h, io_reg(h, 25), 4));
        io_sub(h, io_reg(h, 27), io_reg(h, 8), 32);
    } while (io_cond(h, 3));

    h->pc = IO_S(723e8);
    io_set(h, 8, io_read(h, io_reg(h, 25) + 4, 4));
    if (!io_reg(h, 8))
        goto absent;
    io_set(h, 22, 0);
    do {
        io_move(h, 0, 19, 64);
        io_move(h, 1, 21, 64);
        io_move(h, 2, 20, 64);
        io_set(h, 30, IO_S(72404));
        io_find_arm_io(h);
        io_sub(h, io_reg(h, 0), 1, 32);
        if (io_cond(h, 0))
            goto restore;
        io_set(h, 22, (uint32_t)(io_reg(h, 22) + 1));
        h->pc = IO_S(72410);
        io_set(h, 8, io_read(h, io_reg(h, 25) + 4, 4));
        io_sub(h, io_reg(h, 22), io_reg(h, 8), 32);
    } while (io_cond(h, 3));
absent:
    io_set(h, 0, UINT32_MAX);
restore:
    for (unsigned i = 0; i < 6; i++) {
        h->pc = IO_S(72420) + i * 4;
        unsigned first = i == 0 ? 29 : 18 + 2 * i;
        io_pair_load(h, sp + 0x50 - i * 16, first, i == 0 ? 30 : first - 1, 1);
    }
    io_set(h, 31, sp + 0x60);
    h->pc = IO_S(72438);
    h->pc = io_ret(h);
}

/* IO_STATE_INSTRUCTION_ARMS */
static void io_execute(IOH*h) {
    if(setjmp(h->escape))return;
    for(;;){U next=h->pc+4;
        if (h->boundary && h->pc == h->boundary) {
            h->r->stop = h->pc;
            h->r->value = io_reg(h, 0);
            h->r->returned = 1;
            return;
        }
        switch(h->pc-h->base){
        case 0x7a604:
            io_set(h, 30, next);
            io_find_arm_io(h);
            next = h->pc;
            break;
        case 0x7a608:
            io_sub(h, io_reg(h, 0), 1, 32);
            break;
        case 0x7a60c:
            if (io_cond(h, 1))
                io_halt(h, 4, IO_S(7a810), IO_S(7a810), 0);
            break;
        case 0x7a610:
            io_write(h, io_reg(h, 31) + 0x38, 8, 0);
            break;
        case 0x7a614:
            io_set(h, 20, IO_S(80da));
            break;
        case 0x7a618:
            break;
        case 0x7a61c:
            io_set(h, 3, io_reg(h, 31) + 0x38);
            break;
        case 0x7a620:
            io_move(h, 0, 19, 64);
            break;
        case 0x7a624:
            io_set(h, 1, 0);
            break;
        case 0x7a628:
            io_move(h, 2, 20, 64);
            break;
        case 0x7a62c:
            io_set(h, 30, next);
            next = IO_S(72440);
            break;
        case 0x7a630:
            if (h->entry == IO_S(7a604)) {
                h->r->stop = h->pc;
                h->r->value = io_reg(h, 0);
                return;
            }
            io_sub(h, io_reg(h, 0), 1, 32);
            break;
        case 0x7a634:
            if (io_cond(h, 1))
                next = IO_S(7a778);
            break;
        case 0x7a638:
            io_write(h, io_reg(h, 31) + 0x28, 8, 0);
            break;
        case 0x7a63c:
            io_write(h, io_reg(h, 31) + 0x24, 4, 0);
            break;
        case 0x7a640:
            io_set(h, 20, io_read(h, io_reg(h, 31) + 0x38, 8));
            break;
        case 0x7a644:
            io_pair_load(h, io_reg(h, 19), 4, 5, 0);
            break;
        case 0x7a648:
            io_set(h, 1, IO_S(8123));
            break;
        case 0x7a64c:
            break;
        case 0x7a650:
            io_set(h, 2, io_reg(h, 31) + 0x28);
            break;
        case 0x7a654:
            io_set(h, 3, io_reg(h, 31) + 0x24);
            break;
        case 0x7a658:
            io_move(h, 0, 20, 64);
            break;
        case 0x7a65c:
            io_set(h, 30, next);
            next = IO_S(726a0);
            break;
        case 0x7a660:
            io_sub(h, io_reg(h, 0), 1, 32);
            break;
        case 0x7a664:
            if (io_cond(h, 1))
                next = IO_S(7a794);
            break;
        case 0x7a668:
            io_set(h, 8, io_read(h, io_reg(h, 31) + 0x24, 4));
            break;
        case 0x7a66c:
            io_sub(h, io_reg(h, 8), 4, 32);
            break;
        case 0x7a670:
            if (io_cond(h, 1))
                next = IO_S(7a7a0);
            break;
        case 0x7a674:
            io_set(h, 8, io_read(h, io_reg(h, 31) + 0x28, 8));
            break;
        case 0x7a678:
            io_set(h, 8, io_read(h, io_reg(h, 8), 4));
            break;
        case 0x7a67c:
            io_set(h, 9, io_read(h, io_reg(h, 22) + 0xab0, 8));
            break;
        case 0x7a680:
            io_write(h, io_reg(h, 9) + 0x114, 4, io_reg(h, 8));
            break;
        case 0x7a684:
            h->r->stop = h->pc;
            h->r->value = io_reg(h, 0);
            return;
        case 0x7a778:
            io_set(h, 8, IO_S(80c1));
            break;
        case 0x7a77c:
            break;
        case 0x7a780:
            io_pair_spill(h, io_reg(h, 31) + 8, 0, 20);
            break;
        case 0x7a784:
            io_write(h, io_reg(h, 31), 8, io_reg(h, 8));
            break;
        case 0x7a788:
            io_set(h, 0, IO_S(80ea));
            break;
        case 0x7a78c:
            break;
        case 0x7a790:
            io_pending(h, IO_S(94a84), 1);
            break;
        case 0x8a004: /* bf831af8 stur xzr, [x29, #-0x58] */
            io_write(h,(io_reg(h,29)+UINT64_C(0xffffffffffffffa8)),8,0);
            break;
        case 0x8a008: /* 2294c170 adr x2, #0xd28f */
            io_set(h,2,(h->base+UINT64_C(0xd28f)));
            break;
        case 0x8a00c: /* 1f2003d5 nop  */

            break;
        case 0x8a010: /* a36301d1 sub x3, x29, #0x58 */
            io_set(h,3,(io_reg(h,29)) - (UINT64_C(0x58)));
            break;
        case 0x8a014: /* e00316aa mov x0, x22 */
            io_move(h,0,22,64);
            break;
        case 0x8a018: /* 010080d2 mov x1, #0 */
            io_set(h,1,UINT64_C(0x0));
            break;
        case 0x8a01c: /* 09a1ff97 bl #0x72440 */
            io_set(h,30,next);next=(h->base+UINT64_C(0x72440));
            break;
        case 0x8a020: /* 1f040071 cmp w0, #1 */
            (void)io_sub(h,(uint32_t)(io_reg(h,0)),UINT64_C(0x1),32);
            break;
        case 0x8a024: /* a16e0054 b.ne #0x8adf8 */
            if(io_cond(h,1))next=(h->base+UINT64_C(0x8adf8));
            break;
        case 0x8a028: /* f92700f9 str x25, [sp, #0x48] */
            io_write(h,(io_reg(h,31)+UINT64_C(0x48)),8,io_reg(h,25));
            break;
        case 0x8a02c: /* ff3700f9 str xzr, [sp, #0x68] */
            io_write(h,(io_reg(h,31)+UINT64_C(0x68)),8,0);
            break;
        case 0x8a030: /* bf431ab8 stur wzr, [x29, #-0x5c] */
            io_write(h,(io_reg(h,29)+UINT64_C(0xffffffffffffffa4)),4,(uint32_t)(0));
            break;
        case 0x8a034: /* a0835af8 ldur x0, [x29, #-0x58] */
            io_set(h,0,io_read(h,(io_reg(h,29)+UINT64_C(0xffffffffffffffa8)),8));
            break;
        case 0x8a038: /* c41640a9 ldp x4, x5, [x22] */
            io_pair_load(h,io_reg(h,22),4,5,0);
            break;
        case 0x8a03c: /* e12fc150 adr x1, #0xc63a */
            io_set(h,1,(h->base+UINT64_C(0xc63a)));
            break;
        case 0x8a040: /* 1f2003d5 nop  */

            break;
        case 0x8a044: /* e2a30191 add x2, sp, #0x68 */
            io_set(h,2,(io_reg(h,31)) + (UINT64_C(0x68)));
            break;
        case 0x8a048: /* a37301d1 sub x3, x29, #0x5c */
            io_set(h,3,(io_reg(h,29)) - (UINT64_C(0x5c)));
            break;
        case 0x8a04c: /* 95a1ff97 bl #0x726a0 */
            io_set(h,30,next);next=(h->base+UINT64_C(0x726a0));
            break;
        case 0x8a050: /* 79fefff0 adrp x25, #0x59000 */
            io_set(h,25,(h->base+UINT64_C(0x59000)));
            break;
        case 0x8a054: /* 1f040071 cmp w0, #1 */
            (void)io_sub(h,(uint32_t)(io_reg(h,0)),UINT64_C(0x1),32);
            break;
        case 0x8a058: /* 411c0054 b.ne #0x8a3e0 */
            if(io_cond(h,1))next=(h->base+UINT64_C(0x8a3e0));
            break;
        case 0x8a05c: /* ec3740f9 ldr x12, [sp, #0x68] */
            io_set(h,12,io_read(h,(io_reg(h,31)+UINT64_C(0x68)),8));
            h->r->source=h->s->x[12];
            break;
        case 0x8a060: /* 7bfefff0 adrp x27, #0x59000 */
            io_set(h,27,(h->base+UINT64_C(0x59000)));
            break;
        case 0x8a064: /* 7f3b01b9 str wzr, [x27, #0x138] */
            io_write(h,(io_reg(h,27)+UINT64_C(0x138)),4,(uint32_t)(0));
            break;
        case 0x8a068: /* a9435ab8 ldur w9, [x29, #-0x5c] */
            io_set(h,9,(uint32_t)(io_read(h,(io_reg(h,29)+UINT64_C(0xffffffffffffffa4)),4)));
            h->r->source_bytes=h->s->x[9];
            break;
        case 0x8a06c: /* 3f610071 cmp w9, #0x18 */
            (void)io_sub(h,(uint32_t)(io_reg(h,9)),UINT64_C(0x18),32);
            break;
        case 0x8a070: /* 831b0054 b.lo #0x8a3e0 */
            if(io_cond(h,3))next=(h->base+UINT64_C(0x8a3e0));
            break;
        case 0x8a074: /* 080080d2 mov x8, #0 */
            io_set(h,8,UINT64_C(0x0));
            break;
        case 0x8a078: /* 6a559552 mov w10, #0xaaab */
            io_set(h,10,(uint32_t)(UINT64_C(0xaaab)));
            break;
        case 0x8a07c: /* 4a55b572 movk w10, #0xaaaa, lsl #16 */
            io_set(h,10,(uint32_t)(((uint32_t)(io_reg(h,10))&~UINT64_C(0xffff0000))|UINT64_C(0xaaaa0000)));
            break;
        case 0x8a080: /* 297daa9b umull x9, w9, w10 */
            io_set(h,9,(U)((uint32_t)(io_reg(h,9)))*(U)((uint32_t)(io_reg(h,10))));
            break;
        case 0x8a084: /* 29fd64d3 lsr x9, x9, #0x24 */
            io_set(h,9,(io_reg(h,9)) >> (UINT64_C(0x24)));
            break;
        case 0x8a088: /* 1f2003d5 nop  */

            break;
        case 0x8a08c: /* ead5e858 ldr x10, #0x5bb48 */
            io_set(h,10,io_read(h,(h->base+UINT64_C(0x5bb48)),8));
            break;
        case 0x8a090: /* 1f2003d5 nop  */

            break;
        case 0x8a094: /* 6bd5e858 ldr x11, #0x5bb40 */
            io_set(h,11,io_read(h,(h->base+UINT64_C(0x5bb40)),8));
            break;
        case 0x8a098: /* 8c210091 add x12, x12, #8 */
            io_set(h,12,(io_reg(h,12)) + (UINT64_C(0x8)));
            break;
        case 0x8a09c: /* 8d815ff8 ldur x13, [x12, #-8] */
            io_set(h,13,io_read(h,(io_reg(h,12)+UINT64_C(0xfffffffffffffff8)),8));
            break;
        case 0x8a0a0: /* bf3540f2 tst x13, #0x3fff */
            io_logic(h,(io_reg(h,13))&(UINT64_C(0x3fff)),64);
            break;
        case 0x8a0a4: /* 215e0054 b.ne #0x8ac68 */
            if(io_cond(h,1))next=(h->base+UINT64_C(0x8ac68));
            break;
        case 0x8a0a8: /* 8e0140f9 ldr x14, [x12] */
            io_set(h,14,io_read(h,io_reg(h,12),8));
            break;
        case 0x8a0ac: /* df3540f2 tst x14, #0x3fff */
            io_logic(h,(io_reg(h,14))&(UINT64_C(0x3fff)),64);
            break;
        case 0x8a0b0: /* a15e0054 b.ne #0x8ac84 */
            if(io_cond(h,1))next=(h->base+UINT64_C(0x8ac84));
            break;
        case 0x8a0b4: /* af010eab adds x15, x13, x14 */
            io_set(h,15,io_add(h,io_reg(h,13),io_reg(h,14),64));
            break;
        case 0x8a0b8: /* 425f0054 b.hs #0x8aca0 */
            if(io_cond(h,2))next=(h->base+UINT64_C(0x8aca0));
            break;
        case 0x8a0bc: /* bf010aeb cmp x13, x10 */
            (void)io_sub(h,io_reg(h,13),io_reg(h,10),64);
            break;
        case 0x8a0c0: /* e0314bfa ccmp x15, x11, #0, lo */
            if(io_cond(h,3))(void)io_sub(h,io_reg(h,15),io_reg(h,11),64);else{h->s->nzcv=0;h->s->nzcv_known=1;}
            break;
        case 0x8a0c4: /* c25f0054 b.hs #0x8acbc */
            if(io_cond(h,2))next=(h->base+UINT64_C(0x8acbc));
            break;
        case 0x8a0c8: /* 08050091 add x8, x8, #1 */
            io_set(h,8,(io_reg(h,8)) + (UINT64_C(0x1)));
            break;
        case 0x8a0cc: /* 683b01b9 str w8, [x27, #0x138] */
            io_write(h,(io_reg(h,27)+UINT64_C(0x138)),4,(uint32_t)(io_reg(h,8)));
            break;
        case 0x8a0d0: /* 8c610091 add x12, x12, #0x18 */
            io_set(h,12,(io_reg(h,12)) + (UINT64_C(0x18)));
            break;
        case 0x8a0d4: /* 3f0108eb cmp x9, x8 */
            (void)io_sub(h,io_reg(h,9),io_reg(h,8),64);
            break;
        case 0x8a0d8: /* 21feff54 b.ne #0x8a09c */
            if(io_cond(h,1))next=(h->base+UINT64_C(0x8a09c));
            break;
        case 0x8a0dc: /* 08038052 mov w8, #0x18 */
            io_set(h,8,(uint32_t)(UINT64_C(0x18)));
            break;
        case 0x8a0e0: /* eaff8752 mov w10, #0x3fff */
            io_set(h,10,(uint32_t)(UINT64_C(0x3fff)));
            break;
        case 0x8a0e4: /* 2829289b smaddl x8, w9, w8, x10 */
            io_set(h,8,(U)((int64_t)(int32_t)((uint32_t)(io_reg(h,9)))*(int64_t)(int32_t)((uint32_t)(io_reg(h,8))))+(io_reg(h,10)));
            break;
        case 0x8a0e8: /* 01fd4ed3 lsr x1, x8, #0xe */
            io_set(h,1,(io_reg(h,8)) >> (UINT64_C(0xe)));
            break;
        case 0x8a0ec: /* 40008052 mov w0, #2 */
            io_set(h,0,(uint32_t)(UINT64_C(0x2)));
            break;
        case 0x8a0f0: /* 42008052 mov w2, #2 */
            io_set(h,2,(uint32_t)(UINT64_C(0x2)));
            break;
        case 0x8a0f4: /* 90f4ff97 bl #0x87334 */
            io_pending(h,(h->base+UINT64_C(0x87334)),7);
            break;
        case 0x8a0f8: /* 08c3bff8 ldapr x8, [x24] */
            io_set(h,8,io_read(h,io_reg(h,24),8));
            break;
        case 0x8a0fc: /* 88714036 tbz w8, #8, #0x8af2c */
            if(!(((uint32_t)(io_reg(h,8)))&UINT64_C(0x100)))next=(h->base+UINT64_C(0x8af2c));
            break;
        case 0x8a100: /* a85a4ab9 ldr w8, [x21, #0xa58] */
            io_set(h,8,(uint32_t)(io_read(h,(io_reg(h,21)+UINT64_C(0xa58)),4)));
            break;
        case 0x8a104: /* 28020034 cbz w8, #0x8a148 */
            if(!((uint32_t)(io_reg(h,8))))next=(h->base+UINT64_C(0x8a148));
            break;
        case 0x8a108: /* 09cb0d10 adr x9, #0xa5a68 */
            io_set(h,9,(h->base+UINT64_C(0xa5a68)));
            break;
        case 0x8a10c: /* 1f2003d5 nop  */

            break;
        case 0x8a110: /* 04000014 b #0x8a120 */
            next=(h->base+UINT64_C(0x8a120));
            break;
        case 0x8a114: /* 29610091 add x9, x9, #0x18 */
            io_set(h,9,(io_reg(h,9)) + (UINT64_C(0x18)));
            break;
        case 0x8a118: /* 080500f1 subs x8, x8, #1 */
            io_set(h,8,io_sub(h,io_reg(h,8),UINT64_C(0x1),64));
            break;
        case 0x8a11c: /* 60010054 b.eq #0x8a148 */
            if(io_cond(h,0))next=(h->base+UINT64_C(0x8a148));
            break;
        case 0x8a120: /* 2b815ff8 ldur x11, [x9, #-8] */
            io_set(h,11,io_read(h,(io_reg(h,9)+UINT64_C(0xfffffffffffffff8)),8));
            break;
        case 0x8a124: /* 0a000beb subs x10, x0, x11 */
            io_set(h,10,io_sub(h,io_reg(h,0),io_reg(h,11),64));
            break;
        case 0x8a128: /* 63ffff54 b.lo #0x8a114 */
            if(io_cond(h,3))next=(h->base+UINT64_C(0x8a114));
            break;
        case 0x8a12c: /* 2c0940b9 ldr w12, [x9, #8] */
            io_set(h,12,(uint32_t)(io_read(h,(io_reg(h,9)+UINT64_C(0x8)),4)));
            break;
        case 0x8a130: /* 6b390c8b add x11, x11, x12, lsl #14 */
            io_set(h,11,(io_reg(h,11)) + (((io_reg(h,12)) << 14)));
            break;
        case 0x8a134: /* 7f0100eb cmp x11, x0 */
            (void)io_sub(h,io_reg(h,11),io_reg(h,0),64);
            break;
        case 0x8a138: /* e9feff54 b.ls #0x8a114 */
            if(io_cond(h,9))next=(h->base+UINT64_C(0x8a114));
            break;
        case 0x8a13c: /* 280140f9 ldr x8, [x9] */
            io_set(h,8,io_read(h,io_reg(h,9),8));
            break;
        case 0x8a140: /* 4001088b add x0, x10, x8 */
            io_set(h,0,(io_reg(h,10)) + (io_reg(h,8)));
            break;
        case 0x8a144: /* 02000014 b #0x8a14c */
            next=(h->base+UINT64_C(0x8a14c));
            break;
        case 0x8a148: /* 040d0094 bl #0x8d558 */
            io_pending(h,(h->base+UINT64_C(0x8d558)),1);
            break;
        case 0x8a14c: /* 74fefff0 adrp x20, #0x59000 */
            io_set(h,20,(h->base+UINT64_C(0x59000)));
            break;
        case 0x8a150: /* 809a00f9 str x0, [x20, #0x130] */
            io_write(h,(io_reg(h,20)+UINT64_C(0x130)),8,io_reg(h,0));
            break;
        case 0x8a154: /* 683b41b9 ldr w8, [x27, #0x138] */
            io_set(h,8,(uint32_t)(io_read(h,(io_reg(h,27)+UINT64_C(0x138)),4)));
            break;
        case 0x8a158: /* 48140034 cbz w8, #0x8a3e0 */
            if(!((uint32_t)(io_reg(h,8))))next=(h->base+UINT64_C(0x8a3e0));
            break;
        case 0x8a15c: /* bf831af8 stur xzr, [x29, #-0x58] */
            io_write(h,(io_reg(h,29)+UINT64_C(0xffffffffffffffa8)),8,0);
            break;
        case 0x8a160: /* 6289c170 adr x2, #0xd28f */
            io_set(h,2,(h->base+UINT64_C(0xd28f)));
            break;
        case 0x8a164: /* 1f2003d5 nop  */

            break;
        case 0x8a168: /* a36301d1 sub x3, x29, #0x58 */
            io_set(h,3,(io_reg(h,29)) - (UINT64_C(0x58)));
            break;
        case 0x8a16c: /* e00316aa mov x0, x22 */
            io_move(h,0,22,64);
            break;
        case 0x8a170: /* 010080d2 mov x1, #0 */
            io_set(h,1,UINT64_C(0x0));
            break;
        case 0x8a174: /* b3a0ff97 bl #0x72440 */
            io_set(h,30,next);next=(h->base+UINT64_C(0x72440));
            break;
        case 0x8a178: /* 1f040071 cmp w0, #1 */
            (void)io_sub(h,(uint32_t)(io_reg(h,0)),UINT64_C(0x1),32);
            break;
        case 0x8a17c: /* a16f0054 b.ne #0x8af70 */
            if(io_cond(h,1))next=(h->base+UINT64_C(0x8af70));
            break;
        case 0x8a180: /* ff3700f9 str xzr, [sp, #0x68] */
            io_write(h,(io_reg(h,31)+UINT64_C(0x68)),8,0);
            break;
        case 0x8a184: /* bf431ab8 stur wzr, [x29, #-0x5c] */
            io_write(h,(io_reg(h,29)+UINT64_C(0xffffffffffffffa4)),4,(uint32_t)(0));
            break;
        case 0x8a188: /* a0835af8 ldur x0, [x29, #-0x58] */
            io_set(h,0,io_read(h,(io_reg(h,29)+UINT64_C(0xffffffffffffffa8)),8));
            break;
        case 0x8a18c: /* c41640a9 ldp x4, x5, [x22] */
            io_pair_load(h,io_reg(h,22),4,5,0);
            break;
        case 0x8a190: /* 4125c150 adr x1, #0xc63a */
            io_set(h,1,(h->base+UINT64_C(0xc63a)));
            break;
        case 0x8a194: /* 1f2003d5 nop  */

            break;
        case 0x8a198: /* e2a30191 add x2, sp, #0x68 */
            io_set(h,2,(io_reg(h,31)) + (UINT64_C(0x68)));
            break;
        case 0x8a19c: /* a37301d1 sub x3, x29, #0x5c */
            io_set(h,3,(io_reg(h,29)) - (UINT64_C(0x5c)));
            break;
        case 0x8a1a0: /* 40a1ff97 bl #0x726a0 */
            io_set(h,30,next);next=(h->base+UINT64_C(0x726a0));
            break;
        case 0x8a1a4: /* 1f040071 cmp w0, #1 */
            (void)io_sub(h,(uint32_t)(io_reg(h,0)),UINT64_C(0x1),32);
            break;
        case 0x8a1a8: /* 016f0054 b.ne #0x8af88 */
            if(io_cond(h,1))next=(h->base+UINT64_C(0x8af88));
            break;
        case 0x8a1ac: /* aa435ab8 ldur w10, [x29, #-0x5c] */
            io_set(h,10,(uint32_t)(io_read(h,(io_reg(h,29)+UINT64_C(0xffffffffffffffa4)),4)));
            h->r->source_bytes=h->s->x[10];
            break;
        case 0x8a1b0: /* 5f5d0071 cmp w10, #0x17 */
            (void)io_sub(h,(uint32_t)(io_reg(h,10)),UINT64_C(0x17),32);
            break;
        case 0x8a1b4: /* fc2300f9 str x28, [sp, #0x40] */
            io_write(h,(io_reg(h,31)+UINT64_C(0x40)),8,io_reg(h,28));
            break;
        case 0x8a1b8: /* 88000054 b.hi #0x8a1c8 */
            if(io_cond(h,8))next=(h->base+UINT64_C(0x8a1c8));
            break;
        case 0x8a1bc: /* f70318aa mov x23, x24 */
            io_move(h,23,24,64);
            break;
        case 0x8a1c0: /* 809a40f9 ldr x0, [x20, #0x130] */
            io_set(h,0,io_read(h,(io_reg(h,20)+UINT64_C(0x130)),8));
            break;
        case 0x8a1c4: /* 14000014 b #0x8a214 */
            next=(h->base+UINT64_C(0x8a214));
            break;
        case 0x8a1c8: /* 080080d2 mov x8, #0 */
            io_set(h,8,UINT64_C(0x0));
            break;
        case 0x8a1cc: /* e93740f9 ldr x9, [sp, #0x68] */
            io_set(h,9,io_read(h,(io_reg(h,31)+UINT64_C(0x68)),8));
            h->r->source=h->s->x[9];
            break;
        case 0x8a1d0: /* 6b559552 mov w11, #0xaaab */
            io_set(h,11,(uint32_t)(UINT64_C(0xaaab)));
            break;
        case 0x8a1d4: /* 4b55b572 movk w11, #0xaaaa, lsl #16 */
            io_set(h,11,(uint32_t)(((uint32_t)(io_reg(h,11))&~UINT64_C(0xffff0000))|UINT64_C(0xaaaa0000)));
            break;
        case 0x8a1d8: /* 4a7dab9b umull x10, w10, w11 */
            io_set(h,10,(U)((uint32_t)(io_reg(h,10)))*(U)((uint32_t)(io_reg(h,11))));
            break;
        case 0x8a1dc: /* 4afd64d3 lsr x10, x10, #0x24 */
            io_set(h,10,(io_reg(h,10)) >> (UINT64_C(0x24)));
            break;
        case 0x8a1e0: /* 809a40f9 ldr x0, [x20, #0x130] */
            io_set(h,0,io_read(h,(io_reg(h,20)+UINT64_C(0x130)),8));
            break;
        case 0x8a1e4: /* 4a050a8b add x10, x10, x10, lsl #1 */
            io_set(h,10,(io_reg(h,10)) + (((io_reg(h,10)) << 1)));
            break;
        case 0x8a1e8: /* 4af17dd3 lsl x10, x10, #3 */
            io_set(h,10,(io_reg(h,10)) << (UINT64_C(0x3)));
            break;
        case 0x8a1ec: /* 0b00088b add x11, x0, x8 */
            io_set(h,11,(io_reg(h,0)) + (io_reg(h,8)));
            break;
        case 0x8a1f0: /* 2c01088b add x12, x9, x8 */
            io_set(h,12,(io_reg(h,9)) + (io_reg(h,8)));
            break;
        case 0x8a1f4: /* 8d3940a9 ldp x13, x14, [x12] */
            io_pair_load(h,io_reg(h,12),13,14,0);
            break;
        case 0x8a1f8: /* 8c0940f9 ldr x12, [x12, #0x10] */
            io_set(h,12,io_read(h,(io_reg(h,12)+UINT64_C(0x10)),8));
            break;
        case 0x8a1fc: /* 6eb100a9 stp x14, x12, [x11, #8] */
            io_write(h,(io_reg(h,11)+UINT64_C(0x8)),8,io_reg(h,14));
            io_write(h,((io_reg(h,11)+UINT64_C(0x8)))+8,8,io_reg(h,12));
            break;
        case 0x8a200: /* 6d0100f9 str x13, [x11] */
            io_write(h,io_reg(h,11),8,io_reg(h,13));
            break;
        case 0x8a204: /* 08610091 add x8, x8, #0x18 */
            io_set(h,8,(io_reg(h,8)) + (UINT64_C(0x18)));
            break;
        case 0x8a208: /* 5f0108eb cmp x10, x8 */
            (void)io_sub(h,io_reg(h,10),io_reg(h,8),64);
            break;
        case 0x8a20c: /* 01ffff54 b.ne #0x8a1ec */
            if(io_cond(h,1))next=(h->base+UINT64_C(0x8a1ec));
            break;
        case 0x8a210: /* f70318aa mov x23, x24 */
            io_move(h,23,24,64);
            break;
        case 0x8a214: /* 613b41b9 ldr w1, [x27, #0x138] */
            io_set(h,1,(uint32_t)(io_read(h,(io_reg(h,27)+UINT64_C(0x138)),4)));
            break;
        case 0x8a218: /* 5022fe10 adr x16, #0x86660 */
            io_set(h,16,(h->base+UINT64_C(0x86660)));
            break;
        case 0x8a21c: /* 1f2003d5 nop  */

            break;
        case 0x8a220: /* d19f9cd2 mov x17, #0xe4fe */
            io_set(h,17,UINT64_C(0xe4fe));
            break;
        case 0x8a224: /* 3002c1da pacia x16, x17 */
            io_set(h,16,io_action(h,SPTM_REGIONS_PACIA_X16_X17,UINT64_C(0xdac10230),io_reg(h,16),io_reg(h,17)));
            break;
        case 0x8a228: /* e30310aa mov x3, x16 */
            io_move(h,3,16,64);
            break;
        case 0x8a22c: /* 02038052 mov w2, #0x18 */
            io_set(h,2,(uint32_t)(UINT64_C(0x18)));
            break;
        case 0x8a230: /* 798bff97 bl #0x6d014 */
            io_pending(h,(h->base+UINT64_C(0x6d014)),15);
            break;
        case 0x72440: /* 7f2303d5 pacibsp  */
            io_pac(h);
            break;
        case 0x72444: /* ffc302d1 sub sp, sp, #0xb0 */
            io_set(h,31,(io_reg(h,31)) - (UINT64_C(0xb0)));
            break;
        case 0x72448: /* fa6706a9 stp x26, x25, [sp, #0x60] */
            io_pair_spill(h,(io_reg(h,31)+UINT64_C(0x60)),26,25);
            break;
        case 0x7244c: /* f85f07a9 stp x24, x23, [sp, #0x70] */
            io_pair_spill(h,(io_reg(h,31)+UINT64_C(0x70)),24,23);
            break;
        case 0x72450: /* f65708a9 stp x22, x21, [sp, #0x80] */
            io_pair_spill(h,(io_reg(h,31)+UINT64_C(0x80)),22,21);
            break;
        case 0x72454: /* f44f09a9 stp x20, x19, [sp, #0x90] */
            io_pair_spill(h,(io_reg(h,31)+UINT64_C(0x90)),20,19);
            break;
        case 0x72458: /* fd7b0aa9 stp x29, x30, [sp, #0xa0] */
            io_pair_spill(h,(io_reg(h,31)+UINT64_C(0xa0)),29,30);
            break;
        case 0x7245c: /* fd830291 add x29, sp, #0xa0 */
            io_set(h,29,(io_reg(h,31)) + (UINT64_C(0xa0)));
            break;
        case 0x72460: /* 1f2003d5 nop  */

            break;
        case 0x72464: /* 1f2003d5 nop  */

            break;
        case 0x72468: /* c8b6ce58 ldr x8, #0xfb40 */
            io_set(h,8,io_read(h,(h->base+UINT64_C(0xfb40)),8));
            break;
        case 0x7246c: /* a8831bf8 stur x8, [x29, #-0x48] */
            io_write(h,(io_reg(h,29)+UINT64_C(0xffffffffffffffb8)),8,io_reg(h,8));
            break;
        case 0x72470: /* 00e4006f movi v0.2d, #0000000000000000 */
            h->q0_zero=1;
            break;
        case 0x72474: /* e08301ad stp q0, q0, [sp, #0x30] */
            if(!h->q0_zero)io_halt(h,5,h->pc,64,16);
            for(unsigned j=0;j<4;j++)io_write(h,((io_reg(h,31)+UINT64_C(0x30)))+j*8,8,0);
            break;
        case 0x72478: /* e08300ad stp q0, q0, [sp, #0x10] */
            if(!h->q0_zero)io_halt(h,5,h->pc,64,16);
            for(unsigned j=0;j<4;j++)io_write(h,((io_reg(h,31)+UINT64_C(0x10)))+j*8,8,0);
            break;
        case 0x7247c: /* 400a00b4 cbz x0, #0x725c4 */
            if(!(io_reg(h,0)))next=(h->base+UINT64_C(0x725c4));
            break;
        case 0x72480: /* f50300aa mov x21, x0 */
            io_move(h,21,0,64);
            break;
        case 0x72484: /* 082440a9 ldp x8, x9, [x0] */
            io_pair_load(h,io_reg(h,0),8,9,0);
            break;
        case 0x72488: /* 3f0000f1 cmp x1, #0 */
            (void)io_sub(h,io_reg(h,1),UINT64_C(0x0),64);
            break;
        case 0x7248c: /* 1601819a csel x22, x8, x1, eq */
            if(io_cond(h,0))io_move(h,22,8,64);else io_move(h,22,1,64);
            break;
        case 0x72490: /* 2901088b add x9, x9, x8 */
            io_set(h,9,(io_reg(h,9)) + (io_reg(h,8)));
            break;
        case 0x72494: /* 1f0116eb cmp x8, x22 */
            (void)io_sub(h,io_reg(h,8),io_reg(h,22),64);
            break;
        case 0x72498: /* 209156fa ccmp x9, x22, #0, ls */
            if(io_cond(h,9))(void)io_sub(h,io_reg(h,9),io_reg(h,22),64);else{h->s->nzcv=0;h->s->nzcv_known=1;}
            break;
        case 0x7249c: /* 630b0054 b.lo #0x72608 */
            if(io_cond(h,3))next=(h->base+UINT64_C(0x72608));
            break;
        case 0x724a0: /* f30303aa mov x19, x3 */
            io_move(h,19,3,64);
            break;
        case 0x724a4: /* f40302aa mov x20, x2 */
            io_move(h,20,2,64);
            break;
        case 0x724a8: /* 48004039 ldrb w8, [x2] */
            io_set(h,8,(uint32_t)(io_read(h,io_reg(h,2),1)));
            break;
        case 0x724ac: /* 1fbd0071 cmp w8, #0x2f */
            (void)io_sub(h,(uint32_t)(io_reg(h,8)),UINT64_C(0x2f),32);
            break;
        case 0x724b0: /* 61000054 b.ne #0x724bc */
            if(io_cond(h,1))next=(h->base+UINT64_C(0x724bc));
            break;
        case 0x724b4: /* 881e4038 ldrb w8, [x20, #1]! */
            io_set(h,8,(uint32_t)(io_read(h,(io_reg(h,20)+UINT64_C(0x1)),1)));
            io_set(h,20,io_reg(h,20)+UINT64_C(0x1));
            break;
        case 0x724b8: /* 280a0034 cbz w8, #0x725fc */
            if(!((uint32_t)(io_reg(h,8))))next=(h->base+UINT64_C(0x725fc));
            break;
        case 0x724bc: /* f9430091 add x25, sp, #0x10 */
            io_set(h,25,(io_reg(h,31)) + (UINT64_C(0x10)));
            break;
        case 0x724c0: /* 77accb70 adr x23, #0x9a4f */
            io_set(h,23,(h->base+UINT64_C(0x9a4f)));
            break;
        case 0x724c4: /* 1f2003d5 nop  */

            break;
        case 0x724c8: /* 080080d2 mov x8, #0 */
            io_set(h,8,UINT64_C(0x0));
            break;
        case 0x724cc: /* 896a6838 ldrb w9, [x20, x8] */
            io_set(h,9,(uint32_t)(io_read(h,(io_reg(h,20)+(io_reg(h,8) << 0)),1)));
            break;
        case 0x724d0: /* 29010034 cbz w9, #0x724f4 */
            if(!((uint32_t)(io_reg(h,9))))next=(h->base+UINT64_C(0x724f4));
            break;
        case 0x724d4: /* 3fbd0071 cmp w9, #0x2f */
            (void)io_sub(h,(uint32_t)(io_reg(h,9)),UINT64_C(0x2f),32);
            break;
        case 0x724d8: /* 20010054 b.eq #0x724fc */
            if(io_cond(h,0))next=(h->base+UINT64_C(0x724fc));
            break;
        case 0x724dc: /* 1ffd00f1 cmp x8, #0x3f */
            (void)io_sub(h,io_reg(h,8),UINT64_C(0x3f),64);
            break;
        case 0x724e0: /* 60010054 b.eq #0x7250c */
            if(io_cond(h,0))next=(h->base+UINT64_C(0x7250c));
            break;
        case 0x724e4: /* 296b2838 strb w9, [x25, x8] */
            io_write(h,(io_reg(h,25)+(io_reg(h,8) << 0)),1,(uint32_t)(io_reg(h,9)));
            break;
        case 0x724e8: /* 08050091 add x8, x8, #1 */
            io_set(h,8,(io_reg(h,8)) + (UINT64_C(0x1)));
            break;
        case 0x724ec: /* 896a6838 ldrb w9, [x20, x8] */
            io_set(h,9,(uint32_t)(io_read(h,(io_reg(h,20)+(io_reg(h,8) << 0)),1)));
            break;
        case 0x724f0: /* 29ffff35 cbnz w9, #0x724d4 */
            if(((uint32_t)(io_reg(h,9))))next=(h->base+UINT64_C(0x724d4));
            break;
        case 0x724f4: /* 2903088b add x9, x25, x8 */
            io_set(h,9,(io_reg(h,25)) + (io_reg(h,8)));
            break;
        case 0x724f8: /* 06000014 b #0x72510 */
            next=(h->base+UINT64_C(0x72510));
            break;
        case 0x724fc: /* 8902088b add x9, x20, x8 */
            io_set(h,9,(io_reg(h,20)) + (io_reg(h,8)));
            break;
        case 0x72500: /* 34050091 add x20, x9, #1 */
            io_set(h,20,(io_reg(h,9)) + (UINT64_C(0x1)));
            break;
        case 0x72504: /* 2903088b add x9, x25, x8 */
            io_set(h,9,(io_reg(h,25)) + (io_reg(h,8)));
            break;
        case 0x72508: /* 03000014 b #0x72514 */
            next=(h->base+UINT64_C(0x72514));
            break;
        case 0x7250c: /* e9430091 add x9, sp, #0x10 */
            io_set(h,9,(io_reg(h,31)) + (UINT64_C(0x10)));
            break;
        case 0x72510: /* 9402088b add x20, x20, x8 */
            io_set(h,20,(io_reg(h,20)) + (io_reg(h,8)));
            break;
        case 0x72514: /* 3f010039 strb wzr, [x9] */
            io_write(h,io_reg(h,9),1,(uint32_t)(0));
            break;
        case 0x72518: /* e8434039 ldrb w8, [sp, #0x10] */
            io_set(h,8,(uint32_t)(io_read(h,(io_reg(h,31)+UINT64_C(0x10)),1)));
            break;
        case 0x7251c: /* 08050034 cbz w8, #0x725bc */
            if(!((uint32_t)(io_reg(h,8))))next=(h->base+UINT64_C(0x725bc));
            break;
        case 0x72520: /* ff0700f9 str xzr, [sp, #8] */
            io_write(h,(io_reg(h,31)+UINT64_C(0x8)),8,0);
            break;
        case 0x72524: /* c8220091 add x8, x22, #8 */
            io_set(h,8,(io_reg(h,22)) + (UINT64_C(0x8)));
            break;
        case 0x72528: /* a92a40a9 ldp x9, x10, [x21] */
            io_pair_load(h,io_reg(h,21),9,10,0);
            break;
        case 0x7252c: /* 4a01098b add x10, x10, x9 */
            io_set(h,10,(io_reg(h,10)) + (io_reg(h,9)));
            break;
        case 0x72530: /* 3f0108eb cmp x9, x8 */
            (void)io_sub(h,io_reg(h,9),io_reg(h,8),64);
            break;
        case 0x72534: /* 409148fa ccmp x10, x8, #0, ls */
            if(io_cond(h,9))(void)io_sub(h,io_reg(h,10),io_reg(h,8),64);else{h->s->nzcv=0;h->s->nzcv_known=1;}
            break;
        case 0x72538: /* 83060054 b.lo #0x72608 */
            if(io_cond(h,3))next=(h->base+UINT64_C(0x72608));
            break;
        case 0x7253c: /* c80640b9 ldr w8, [x22, #4] */
            io_set(h,8,(uint32_t)(io_read(h,(io_reg(h,22)+UINT64_C(0x4)),4)));
            break;
        case 0x72540: /* 28040034 cbz w8, #0x725c4 */
            if(!((uint32_t)(io_reg(h,8))))next=(h->base+UINT64_C(0x725c4));
            break;
        case 0x72544: /* e00315aa mov x0, x21 */
            io_move(h,0,21,64);
            break;
        case 0x72548: /* e10316aa mov x1, x22 */
            io_move(h,1,22,64);
            break;
        case 0x7254c: /* 31000094 bl #0x72610 */
            io_set(h,30,next);next=(h->base+UINT64_C(0x72610));
            break;
        case 0x72550: /* f80300aa mov x24, x0 */
            io_move(h,24,0,64);
            break;
        case 0x72554: /* 3a008052 mov w26, #1 */
            io_set(h,26,(uint32_t)(UINT64_C(0x1)));
            break;
        case 0x72558: /* a41640a9 ldp x4, x5, [x21] */
            io_pair_load(h,io_reg(h,21),4,5,0);
            break;
        case 0x7255c: /* e2230091 add x2, sp, #8 */
            io_set(h,2,(io_reg(h,31)) + (UINT64_C(0x8)));
            break;
        case 0x72560: /* e3130091 add x3, sp, #4 */
            io_set(h,3,(io_reg(h,31)) + (UINT64_C(0x4)));
            break;
        case 0x72564: /* e00318aa mov x0, x24 */
            io_move(h,0,24,64);
            break;
        case 0x72568: /* e10317aa mov x1, x23 */
            io_move(h,1,23,64);
            break;
        case 0x7256c: /* 4d000094 bl #0x726a0 */
            io_set(h,30,next);next=(h->base+UINT64_C(0x726a0));
            break;
        case 0x72570: /* 1f040071 cmp w0, #1 */
            (void)io_sub(h,(uint32_t)(io_reg(h,0)),UINT64_C(0x1),32);
            break;
        case 0x72574: /* 81020054 b.ne #0x725c4 */
            if(io_cond(h,1))next=(h->base+UINT64_C(0x725c4));
            break;
        case 0x72578: /* e00740f9 ldr x0, [sp, #8] */
            io_set(h,0,io_read(h,(io_reg(h,31)+UINT64_C(0x8)),8));
            break;
        case 0x7257c: /* e1430091 add x1, sp, #0x10 */
            io_set(h,1,(io_reg(h,31)) + (UINT64_C(0x10)));
            break;
        case 0x72580: /* c5edff97 bl #0x6dc94 */
            io_set(h,30,next);io_strings(h);
            break;
        case 0x72584: /* 40010034 cbz w0, #0x725ac */
            if(!((uint32_t)(io_reg(h,0))))next=(h->base+UINT64_C(0x725ac));
            break;
        case 0x72588: /* c80640b9 ldr w8, [x22, #4] */
            io_set(h,8,(uint32_t)(io_read(h,(io_reg(h,22)+UINT64_C(0x4)),4)));
            break;
        case 0x7258c: /* 5f0308eb cmp x26, x8 */
            (void)io_sub(h,io_reg(h,26),io_reg(h,8),64);
            break;
        case 0x72590: /* a2010054 b.hs #0x725c4 */
            if(io_cond(h,2))next=(h->base+UINT64_C(0x725c4));
            break;
        case 0x72594: /* e00315aa mov x0, x21 */
            io_move(h,0,21,64);
            break;
        case 0x72598: /* e10318aa mov x1, x24 */
            io_move(h,1,24,64);
            break;
        case 0x7259c: /* 8a000094 bl #0x727c4 */
            io_set(h,30,next);next=(h->base+UINT64_C(0x727c4));
            break;
        case 0x725a0: /* f80300aa mov x24, x0 */
            io_move(h,24,0,64);
            break;
        case 0x725a4: /* 5a070091 add x26, x26, #1 */
            io_set(h,26,(io_reg(h,26)) + (UINT64_C(0x1)));
            break;
        case 0x725a8: /* ecffff17 b #0x72558 */
            next=(h->base+UINT64_C(0x72558));
            break;
        case 0x725ac: /* 00008012 mov w0, #-1 */
            io_set(h,0,(uint32_t)(UINT64_C(0xffffffffffffffff)));
            break;
        case 0x725b0: /* f60318aa mov x22, x24 */
            io_move(h,22,24,64);
            break;
        case 0x725b4: /* b8f8ffb5 cbnz x24, #0x724c8 */
            if((io_reg(h,24)))next=(h->base+UINT64_C(0x724c8));
            break;
        case 0x725b8: /* 04000014 b #0x725c8 */
            next=(h->base+UINT64_C(0x725c8));
            break;
        case 0x725bc: /* 88024039 ldrb w8, [x20] */
            io_set(h,8,(uint32_t)(io_read(h,io_reg(h,20),1)));
            break;
        case 0x725c0: /* e8010034 cbz w8, #0x725fc */
            if(!((uint32_t)(io_reg(h,8))))next=(h->base+UINT64_C(0x725fc));
            break;
        case 0x725c4: /* 00008012 mov w0, #-1 */
            io_set(h,0,(uint32_t)(UINT64_C(0xffffffffffffffff)));
            break;
        case 0x725c8: /* a8835bf8 ldur x8, [x29, #-0x48] */
            io_set(h,8,io_read(h,(io_reg(h,29)+UINT64_C(0xffffffffffffffb8)),8));
            break;
        case 0x725cc: /* 1f2003d5 nop  */

            break;
        case 0x725d0: /* 1f2003d5 nop  */

            break;
        case 0x725d4: /* 69abce58 ldr x9, #0xfb40 */
            io_set(h,9,io_read(h,(h->base+UINT64_C(0xfb40)),8));
            break;
        case 0x725d8: /* 3f0108eb cmp x9, x8 */
            (void)io_sub(h,io_reg(h,9),io_reg(h,8),64);
            break;
        case 0x725dc: /* 81010054 b.ne #0x7260c */
            if(io_cond(h,1))next=(h->base+UINT64_C(0x7260c));
            break;
        case 0x725e0: /* fd7b4aa9 ldp x29, x30, [sp, #0xa0] */
            io_pair_load(h,(io_reg(h,31)+UINT64_C(0xa0)),29,30,1);
            break;
        case 0x725e4: /* f44f49a9 ldp x20, x19, [sp, #0x90] */
            io_pair_load(h,(io_reg(h,31)+UINT64_C(0x90)),20,19,1);
            break;
        case 0x725e8: /* f65748a9 ldp x22, x21, [sp, #0x80] */
            io_pair_load(h,(io_reg(h,31)+UINT64_C(0x80)),22,21,1);
            break;
        case 0x725ec: /* f85f47a9 ldp x24, x23, [sp, #0x70] */
            io_pair_load(h,(io_reg(h,31)+UINT64_C(0x70)),24,23,1);
            break;
        case 0x725f0: /* fa6746a9 ldp x26, x25, [sp, #0x60] */
            io_pair_load(h,(io_reg(h,31)+UINT64_C(0x60)),26,25,1);
            break;
        case 0x725f4: /* ffc30291 add sp, sp, #0xb0 */
            io_set(h,31,(io_reg(h,31)) + (UINT64_C(0xb0)));
            break;
        case 0x725f8: /* ff0f5fd6 retab  */
            next=io_ret(h);
            break;
        case 0x725fc: /* 760200f9 str x22, [x19] */
            io_write(h,io_reg(h,19),8,io_reg(h,22));
            break;
        case 0x72600: /* 20008052 mov w0, #1 */
            io_set(h,0,(uint32_t)(UINT64_C(0x1)));
            break;
        case 0x72604: /* f1ffff17 b #0x725c8 */
            next=(h->base+UINT64_C(0x725c8));
            break;
        case 0x72608: /* 841b0094 bl #0x79418 */
            io_pending(h,(h->base+UINT64_C(0x79418)),0);
            break;
        case 0x7260c: /* c3edff97 bl #0x6dd18 */
            io_pending(h,(h->base+UINT64_C(0x6dd18)),0);
            break;
        case 0x72610: /* 7f2303d5 pacibsp  */
            io_pac(h);
            break;
        case 0x72614: /* fd7bbfa9 stp x29, x30, [sp, #-0x10]! */
            io_set(h,31,(io_reg(h,31)+UINT64_C(0xfffffffffffffff0)));
            io_pair_spill(h,io_reg(h,31),29,30);
            break;
        case 0x72618: /* fd030091 mov x29, sp */
            io_move(h,29,31,64);
            break;
        case 0x7261c: /* a10300b4 cbz x1, #0x72690 */
            if(!(io_reg(h,1)))next=(h->base+UINT64_C(0x72690));
            break;
        case 0x72620: /* e80300aa mov x8, x0 */
            io_move(h,8,0,64);
            break;
        case 0x72624: /* 20200091 add x0, x1, #8 */
            io_set(h,0,(io_reg(h,1)) + (UINT64_C(0x8)));
            break;
        case 0x72628: /* 092140a9 ldp x9, x8, [x8] */
            io_pair_load(h,io_reg(h,8),9,8,0);
            break;
        case 0x7262c: /* 0801098b add x8, x8, x9 */
            io_set(h,8,(io_reg(h,8)) + (io_reg(h,9)));
            break;
        case 0x72630: /* 3f0100eb cmp x9, x0 */
            (void)io_sub(h,io_reg(h,9),io_reg(h,0),64);
            break;
        case 0x72634: /* 009140fa ccmp x8, x0, #0, ls */
            if(io_cond(h,9))(void)io_sub(h,io_reg(h,8),io_reg(h,0),64);else{h->s->nzcv=0;h->s->nzcv_known=1;}
            break;
        case 0x72638: /* 23030054 b.lo #0x7269c */
            if(io_cond(h,3))next=(h->base+UINT64_C(0x7269c));
            break;
        case 0x7263c: /* 2a0040b9 ldr w10, [x1] */
            io_set(h,10,(uint32_t)(io_read(h,io_reg(h,1),4)));
            break;
        case 0x72640: /* 8a020034 cbz w10, #0x72690 */
            if(!((uint32_t)(io_reg(h,10))))next=(h->base+UINT64_C(0x72690));
            break;
        case 0x72644: /* 0b900091 add x11, x0, #0x24 */
            io_set(h,11,(io_reg(h,0)) + (UINT64_C(0x24)));
            break;
        case 0x72648: /* 7f0109eb cmp x11, x9 */
            (void)io_sub(h,io_reg(h,11),io_reg(h,9),64);
            break;
        case 0x7264c: /* 00214bfa ccmp x8, x11, #0, hs */
            if(io_cond(h,2))(void)io_sub(h,io_reg(h,8),io_reg(h,11),64);else{h->s->nzcv=0;h->s->nzcv_known=1;}
            break;
        case 0x72650: /* 63020054 b.lo #0x7269c */
            if(io_cond(h,3))next=(h->base+UINT64_C(0x7269c));
            break;
        case 0x72654: /* 0b2040b9 ldr w11, [x0, #0x20] */
            io_set(h,11,(uint32_t)(io_read(h,(io_reg(h,0)+UINT64_C(0x20)),4)));
            break;
        case 0x72658: /* 0b000bab adds x11, x0, x11 */
            io_set(h,11,io_add(h,io_reg(h,0),io_reg(h,11),64));
            break;
        case 0x7265c: /* ed379f1a cset w13, hs */
            io_set(h,13,(uint32_t)(io_cond(h,2)));
            break;
        case 0x72660: /* 6b9d00b1 adds x11, x11, #0x27 */
            io_set(h,11,io_add(h,io_reg(h,11),UINT64_C(0x27),64));
            break;
        case 0x72664: /* ec379f1a cset w12, hs */
            io_set(h,12,(uint32_t)(io_cond(h,2)));
            break;
        case 0x72668: /* ad010037 tbnz w13, #0, #0x7269c */
            if((((uint32_t)(io_reg(h,13)))&UINT64_C(0x1)))next=(h->base+UINT64_C(0x7269c));
            break;
        case 0x7266c: /* 8c010035 cbnz w12, #0x7269c */
            if(((uint32_t)(io_reg(h,12))))next=(h->base+UINT64_C(0x7269c));
            break;
        case 0x72670: /* 60f57e92 and x0, x11, #0xfffffffffffffffc */
            io_set(h,0,(io_reg(h,11)) & (UINT64_C(0xfffffffffffffffc)));
            break;
        case 0x72674: /* 4a050071 subs w10, w10, #1 */
            io_set(h,10,(uint32_t)(io_sub(h,(uint32_t)(io_reg(h,10)),UINT64_C(0x1),32)));
            break;
        case 0x72678: /* 61feff54 b.ne #0x72644 */
            if(io_cond(h,1))next=(h->base+UINT64_C(0x72644));
            break;
        case 0x7267c: /* 3f0100eb cmp x9, x0 */
            (void)io_sub(h,io_reg(h,9),io_reg(h,0),64);
            break;
        case 0x72680: /* 009140fa ccmp x8, x0, #0, ls */
            if(io_cond(h,9))(void)io_sub(h,io_reg(h,8),io_reg(h,0),64);else{h->s->nzcv=0;h->s->nzcv_known=1;}
            break;
        case 0x72684: /* c3000054 b.lo #0x7269c */
            if(io_cond(h,3))next=(h->base+UINT64_C(0x7269c));
            break;
        case 0x72688: /* fd7bc1a8 ldp x29, x30, [sp], #0x10 */
            io_pair_load(h,io_reg(h,31),29,30,1);
            io_set(h,31,io_reg(h,31)+UINT64_C(0x10));
            break;
        case 0x7268c: /* ff0f5fd6 retab  */
            next=io_ret(h);
            break;
        case 0x72690: /* 000080d2 mov x0, #0 */
            io_set(h,0,UINT64_C(0x0));
            break;
        case 0x72694: /* fd7bc1a8 ldp x29, x30, [sp], #0x10 */
            io_pair_load(h,io_reg(h,31),29,30,1);
            io_set(h,31,io_reg(h,31)+UINT64_C(0x10));
            break;
        case 0x72698: /* ff0f5fd6 retab  */
            next=io_ret(h);
            break;
        case 0x7269c: /* 5f1b0094 bl #0x79418 */
            io_pending(h,(h->base+UINT64_C(0x79418)),0);
            break;
        case 0x726a0: /* 7f2303d5 pacibsp  */
            io_pac(h);
            break;
        case 0x726a4: /* fc6fbaa9 stp x28, x27, [sp, #-0x60]! */
            io_set(h,31,(io_reg(h,31)+UINT64_C(0xffffffffffffffa0)));
            io_pair_spill(h,io_reg(h,31),28,27);
            break;
        case 0x726a8: /* fa6701a9 stp x26, x25, [sp, #0x10] */
            io_pair_spill(h,(io_reg(h,31)+UINT64_C(0x10)),26,25);
            break;
        case 0x726ac: /* f85f02a9 stp x24, x23, [sp, #0x20] */
            io_pair_spill(h,(io_reg(h,31)+UINT64_C(0x20)),24,23);
            break;
        case 0x726b0: /* f65703a9 stp x22, x21, [sp, #0x30] */
            io_pair_spill(h,(io_reg(h,31)+UINT64_C(0x30)),22,21);
            break;
        case 0x726b4: /* f44f04a9 stp x20, x19, [sp, #0x40] */
            io_pair_spill(h,(io_reg(h,31)+UINT64_C(0x40)),20,19);
            break;
        case 0x726b8: /* fd7b05a9 stp x29, x30, [sp, #0x50] */
            io_pair_spill(h,(io_reg(h,31)+UINT64_C(0x50)),29,30);
            break;
        case 0x726bc: /* fd430191 add x29, sp, #0x50 */
            io_set(h,29,(io_reg(h,31)) + (UINT64_C(0x50)));
            break;
        case 0x726c0: /* 600600b4 cbz x0, #0x7278c */
            if(!(io_reg(h,0)))next=(h->base+UINT64_C(0x7278c));
            break;
        case 0x726c4: /* f50304aa mov x21, x4 */
            io_move(h,21,4,64);
            break;
        case 0x726c8: /* f70300aa mov x23, x0 */
            io_move(h,23,0,64);
            break;
        case 0x726cc: /* 18200091 add x24, x0, #8 */
            io_set(h,24,(io_reg(h,0)) + (UINT64_C(0x8)));
            break;
        case 0x726d0: /* 1f0304eb cmp x24, x4 */
            (void)io_sub(h,io_reg(h,24),io_reg(h,4),64);
            break;
        case 0x726d4: /* 63070054 b.lo #0x727c0 */
            if(io_cond(h,3))next=(h->base+UINT64_C(0x727c0));
            break;
        case 0x726d8: /* b900158b add x25, x5, x21 */
            io_set(h,25,(io_reg(h,5)) + (io_reg(h,21)));
            break;
        case 0x726dc: /* 3f0318eb cmp x25, x24 */
            (void)io_sub(h,io_reg(h,25),io_reg(h,24),64);
            break;
        case 0x726e0: /* 03070054 b.lo #0x727c0 */
            if(io_cond(h,3))next=(h->base+UINT64_C(0x727c0));
            break;
        case 0x726e4: /* e80240b9 ldr w8, [x23] */
            io_set(h,8,(uint32_t)(io_read(h,io_reg(h,23),4)));
            break;
        case 0x726e8: /* 28050034 cbz w8, #0x7278c */
            if(!((uint32_t)(io_reg(h,8))))next=(h->base+UINT64_C(0x7278c));
            break;
        case 0x726ec: /* f30303aa mov x19, x3 */
            io_move(h,19,3,64);
            break;
        case 0x726f0: /* f40302aa mov x20, x2 */
            io_move(h,20,2,64);
            break;
        case 0x726f4: /* f60301aa mov x22, x1 */
            io_move(h,22,1,64);
            break;
        case 0x726f8: /* 1a008052 mov w26, #0 */
            io_set(h,26,(uint32_t)(UINT64_C(0x0)));
            break;
        case 0x726fc: /* 1f0315eb cmp x24, x21 */
            (void)io_sub(h,io_reg(h,24),io_reg(h,21),64);
            break;
        case 0x72700: /* 03060054 b.lo #0x727c0 */
            if(io_cond(h,3))next=(h->base+UINT64_C(0x727c0));
            break;
        case 0x72704: /* 3f0318eb cmp x25, x24 */
            (void)io_sub(h,io_reg(h,25),io_reg(h,24),64);
            break;
        case 0x72708: /* c3050054 b.lo #0x727c0 */
            if(io_cond(h,3))next=(h->base+UINT64_C(0x727c0));
            break;
        case 0x7270c: /* 08930091 add x8, x24, #0x24 */
            io_set(h,8,(io_reg(h,24)) + (UINT64_C(0x24)));
            break;
        case 0x72710: /* 1f0115eb cmp x8, x21 */
            (void)io_sub(h,io_reg(h,8),io_reg(h,21),64);
            break;
        case 0x72714: /* 63050054 b.lo #0x727c0 */
            if(io_cond(h,3))next=(h->base+UINT64_C(0x727c0));
            break;
        case 0x72718: /* 3f0308eb cmp x25, x8 */
            (void)io_sub(h,io_reg(h,25),io_reg(h,8),64);
            break;
        case 0x7271c: /* 23050054 b.lo #0x727c0 */
            if(io_cond(h,3))next=(h->base+UINT64_C(0x727c0));
            break;
        case 0x72720: /* 1b9300b1 adds x27, x24, #0x24 */
            io_set(h,27,io_add(h,io_reg(h,24),UINT64_C(0x24),64));
            break;
        case 0x72724: /* ea379f1a cset w10, hs */
            io_set(h,10,(uint32_t)(io_cond(h,2)));
            break;
        case 0x72728: /* 082340b9 ldr w8, [x24, #0x20] */
            io_set(h,8,(uint32_t)(io_read(h,(io_reg(h,24)+UINT64_C(0x20)),4)));
            break;
        case 0x7272c: /* 08011bab adds x8, x8, x27 */
            io_set(h,8,io_add(h,io_reg(h,8),io_reg(h,27),64));
            break;
        case 0x72730: /* e9379f1a cset w9, hs */
            io_set(h,9,(uint32_t)(io_cond(h,2)));
            break;
        case 0x72734: /* 6a040037 tbnz w10, #0, #0x727c0 */
            if((((uint32_t)(io_reg(h,10)))&UINT64_C(0x1)))next=(h->base+UINT64_C(0x727c0));
            break;
        case 0x72738: /* 49040035 cbnz w9, #0x727c0 */
            if(((uint32_t)(io_reg(h,9))))next=(h->base+UINT64_C(0x727c0));
            break;
        case 0x7273c: /* 1f0115eb cmp x8, x21 */
            (void)io_sub(h,io_reg(h,8),io_reg(h,21),64);
            break;
        case 0x72740: /* 03040054 b.lo #0x727c0 */
            if(io_cond(h,3))next=(h->base+UINT64_C(0x727c0));
            break;
        case 0x72744: /* 1f0119eb cmp x8, x25 */
            (void)io_sub(h,io_reg(h,8),io_reg(h,25),64);
            break;
        case 0x72748: /* c8030054 b.hi #0x727c0 */
            if(io_cond(h,8))next=(h->base+UINT64_C(0x727c0));
            break;
        case 0x7274c: /* e00318aa mov x0, x24 */
            io_move(h,0,24,64);
            break;
        case 0x72750: /* e10316aa mov x1, x22 */
            io_move(h,1,22,64);
            break;
        case 0x72754: /* 50edff97 bl #0x6dc94 */
            io_set(h,30,next);io_strings(h);
            break;
        case 0x72758: /* a0020034 cbz w0, #0x727ac */
            if(!((uint32_t)(io_reg(h,0))))next=(h->base+UINT64_C(0x727ac));
            break;
        case 0x7275c: /* 082340b9 ldr w8, [x24, #0x20] */
            io_set(h,8,(uint32_t)(io_read(h,(io_reg(h,24)+UINT64_C(0x20)),4)));
            break;
        case 0x72760: /* 080308ab adds x8, x24, x8 */
            io_set(h,8,io_add(h,io_reg(h,24),io_reg(h,8),64));
            break;
        case 0x72764: /* ea379f1a cset w10, hs */
            io_set(h,10,(uint32_t)(io_cond(h,2)));
            break;
        case 0x72768: /* 089d00b1 adds x8, x8, #0x27 */
            io_set(h,8,io_add(h,io_reg(h,8),UINT64_C(0x27),64));
            break;
        case 0x7276c: /* e9379f1a cset w9, hs */
            io_set(h,9,(uint32_t)(io_cond(h,2)));
            break;
        case 0x72770: /* 8a020037 tbnz w10, #0, #0x727c0 */
            if((((uint32_t)(io_reg(h,10)))&UINT64_C(0x1)))next=(h->base+UINT64_C(0x727c0));
            break;
        case 0x72774: /* 69020035 cbnz w9, #0x727c0 */
            if(((uint32_t)(io_reg(h,9))))next=(h->base+UINT64_C(0x727c0));
            break;
        case 0x72778: /* 18f57e92 and x24, x8, #0xfffffffffffffffc */
            io_set(h,24,(io_reg(h,8)) & (UINT64_C(0xfffffffffffffffc)));
            break;
        case 0x7277c: /* 5a070011 add w26, w26, #1 */
            io_set(h,26,(uint32_t)(((uint32_t)(io_reg(h,26))) + (UINT64_C(0x1))));
            break;
        case 0x72780: /* e80240b9 ldr w8, [x23] */
            io_set(h,8,(uint32_t)(io_read(h,io_reg(h,23),4)));
            break;
        case 0x72784: /* 5f03086b cmp w26, w8 */
            (void)io_sub(h,(uint32_t)(io_reg(h,26)),(uint32_t)(io_reg(h,8)),32);
            break;
        case 0x72788: /* a3fbff54 b.lo #0x726fc */
            if(io_cond(h,3))next=(h->base+UINT64_C(0x726fc));
            break;
        case 0x7278c: /* 00008012 mov w0, #-1 */
            io_set(h,0,(uint32_t)(UINT64_C(0xffffffffffffffff)));
            break;
        case 0x72790: /* fd7b45a9 ldp x29, x30, [sp, #0x50] */
            io_pair_load(h,(io_reg(h,31)+UINT64_C(0x50)),29,30,1);
            break;
        case 0x72794: /* f44f44a9 ldp x20, x19, [sp, #0x40] */
            io_pair_load(h,(io_reg(h,31)+UINT64_C(0x40)),20,19,1);
            break;
        case 0x72798: /* f65743a9 ldp x22, x21, [sp, #0x30] */
            io_pair_load(h,(io_reg(h,31)+UINT64_C(0x30)),22,21,1);
            break;
        case 0x7279c: /* f85f42a9 ldp x24, x23, [sp, #0x20] */
            io_pair_load(h,(io_reg(h,31)+UINT64_C(0x20)),24,23,1);
            break;
        case 0x727a0: /* fa6741a9 ldp x26, x25, [sp, #0x10] */
            io_pair_load(h,(io_reg(h,31)+UINT64_C(0x10)),26,25,1);
            break;
        case 0x727a4: /* fc6fc6a8 ldp x28, x27, [sp], #0x60 */
            io_pair_load(h,io_reg(h,31),28,27,1);
            io_set(h,31,io_reg(h,31)+UINT64_C(0x60));
            break;
        case 0x727a8: /* ff0f5fd6 retab  */
            next=io_ret(h);
            break;
        case 0x727ac: /* 9b0200f9 str x27, [x20] */
            io_write(h,io_reg(h,20),8,io_reg(h,27));
            break;
        case 0x727b0: /* 082340b9 ldr w8, [x24, #0x20] */
            io_set(h,8,(uint32_t)(io_read(h,(io_reg(h,24)+UINT64_C(0x20)),4)));
            break;
        case 0x727b4: /* 680200b9 str w8, [x19] */
            io_write(h,io_reg(h,19),4,(uint32_t)(io_reg(h,8)));
            break;
        case 0x727b8: /* 20008052 mov w0, #1 */
            io_set(h,0,(uint32_t)(UINT64_C(0x1)));
            break;
        case 0x727bc: /* f5ffff17 b #0x72790 */
            next=(h->base+UINT64_C(0x72790));
            break;
        case 0x727c0: /* 161b0094 bl #0x79418 */
            io_pending(h,(h->base+UINT64_C(0x79418)),0);
            break;
        case 0x727c4: /* 7f2303d5 pacibsp  */
            io_pac(h);
            break;
        case 0x727c8: /* f657bda9 stp x22, x21, [sp, #-0x30]! */
            io_set(h,31,(io_reg(h,31)+UINT64_C(0xffffffffffffffd0)));
            io_pair_spill(h,io_reg(h,31),22,21);
            break;
        case 0x727cc: /* f44f01a9 stp x20, x19, [sp, #0x10] */
            io_pair_spill(h,(io_reg(h,31)+UINT64_C(0x10)),20,19);
            break;
        case 0x727d0: /* fd7b02a9 stp x29, x30, [sp, #0x20] */
            io_pair_spill(h,(io_reg(h,31)+UINT64_C(0x20)),29,30);
            break;
        case 0x727d4: /* fd830091 add x29, sp, #0x20 */
            io_set(h,29,(io_reg(h,31)) + (UINT64_C(0x20)));
            break;
        case 0x727d8: /* 28200091 add x8, x1, #8 */
            io_set(h,8,(io_reg(h,1)) + (UINT64_C(0x8)));
            break;
        case 0x727dc: /* 092840a9 ldp x9, x10, [x0] */
            io_pair_load(h,io_reg(h,0),9,10,0);
            break;
        case 0x727e0: /* 4a01098b add x10, x10, x9 */
            io_set(h,10,(io_reg(h,10)) + (io_reg(h,9)));
            break;
        case 0x727e4: /* 3f0108eb cmp x9, x8 */
            (void)io_sub(h,io_reg(h,9),io_reg(h,8),64);
            break;
        case 0x727e8: /* 409148fa ccmp x10, x8, #0, ls */
            if(io_cond(h,9))(void)io_sub(h,io_reg(h,10),io_reg(h,8),64);else{h->s->nzcv=0;h->s->nzcv_known=1;}
            break;
        case 0x727ec: /* a3020054 b.lo #0x72840 */
            if(io_cond(h,3))next=(h->base+UINT64_C(0x72840));
            break;
        case 0x727f0: /* f30301aa mov x19, x1 */
            io_move(h,19,1,64);
            break;
        case 0x727f4: /* f40300aa mov x20, x0 */
            io_move(h,20,0,64);
            break;
        case 0x727f8: /* 86ffff97 bl #0x72610 */
            io_set(h,30,next);next=(h->base+UINT64_C(0x72610));
            break;
        case 0x727fc: /* e10300aa mov x1, x0 */
            io_move(h,1,0,64);
            break;
        case 0x72800: /* 600100b4 cbz x0, #0x7282c */
            if(!(io_reg(h,0)))next=(h->base+UINT64_C(0x7282c));
            break;
        case 0x72804: /* 680640b9 ldr w8, [x19, #4] */
            io_set(h,8,(uint32_t)(io_read(h,(io_reg(h,19)+UINT64_C(0x4)),4)));
            break;
        case 0x72808: /* 28010034 cbz w8, #0x7282c */
            if(!((uint32_t)(io_reg(h,8))))next=(h->base+UINT64_C(0x7282c));
            break;
        case 0x7280c: /* 15008052 mov w21, #0 */
            io_set(h,21,(uint32_t)(UINT64_C(0x0)));
            break;
        case 0x72810: /* e00314aa mov x0, x20 */
            io_move(h,0,20,64);
            break;
        case 0x72814: /* ecffff97 bl #0x727c4 */
            io_set(h,30,next);next=(h->base+UINT64_C(0x727c4));
            break;
        case 0x72818: /* e10300aa mov x1, x0 */
            io_move(h,1,0,64);
            break;
        case 0x7281c: /* b5060011 add w21, w21, #1 */
            io_set(h,21,(uint32_t)(((uint32_t)(io_reg(h,21))) + (UINT64_C(0x1))));
            break;
        case 0x72820: /* 680640b9 ldr w8, [x19, #4] */
            io_set(h,8,(uint32_t)(io_read(h,(io_reg(h,19)+UINT64_C(0x4)),4)));
            break;
        case 0x72824: /* bf02086b cmp w21, w8 */
            (void)io_sub(h,(uint32_t)(io_reg(h,21)),(uint32_t)(io_reg(h,8)),32);
            break;
        case 0x72828: /* 43ffff54 b.lo #0x72810 */
            if(io_cond(h,3))next=(h->base+UINT64_C(0x72810));
            break;
        case 0x7282c: /* e00301aa mov x0, x1 */
            io_move(h,0,1,64);
            break;
        case 0x72830: /* fd7b42a9 ldp x29, x30, [sp, #0x20] */
            io_pair_load(h,(io_reg(h,31)+UINT64_C(0x20)),29,30,1);
            break;
        case 0x72834: /* f44f41a9 ldp x20, x19, [sp, #0x10] */
            io_pair_load(h,(io_reg(h,31)+UINT64_C(0x10)),20,19,1);
            break;
        case 0x72838: /* f657c3a8 ldp x22, x21, [sp], #0x30 */
            io_pair_load(h,io_reg(h,31),22,21,1);
            io_set(h,31,io_reg(h,31)+UINT64_C(0x30));
            break;
        case 0x7283c: /* ff0f5fd6 retab  */
            next=io_ret(h);
            break;
        case 0x72840: /* f61a0094 bl #0x79418 */
            io_pending(h,(h->base+UINT64_C(0x79418)),0);
            break;
        case 0x8ac68: /* 49d0c010 adr x9, #0xc670 */
            io_set(h,9,(h->base+UINT64_C(0xc670)));
            break;
        case 0x8ac6c: /* 1f2003d5 nop  */

            break;
        case 0x8ac70: /* e8b700a9 stp x8, x13, [sp, #8] */
            io_write(h,(io_reg(h,31)+UINT64_C(0x8)),8,io_reg(h,8));
            io_write(h,((io_reg(h,31)+UINT64_C(0x8)))+8,8,io_reg(h,13));
            break;
        case 0x8ac74: /* e90300f9 str x9, [sp] */
            io_write(h,io_reg(h,31),8,io_reg(h,9));
            break;
        case 0x8ac78: /* 80cec030 adr x0, #0xc649 */
            io_set(h,0,(h->base+UINT64_C(0xc649)));
            break;
        case 0x8ac7c: /* 1f2003d5 nop  */

            break;
        case 0x8ac80: /* 81270094 bl #0x94a84 */
            io_pending(h,(h->base+UINT64_C(0x94a84)),1);
            break;
        case 0x8ac84: /* 69cfc010 adr x9, #0xc670 */
            io_set(h,9,(h->base+UINT64_C(0xc670)));
            break;
        case 0x8ac88: /* 1f2003d5 nop  */

            break;
        case 0x8ac8c: /* e8bb00a9 stp x8, x14, [sp, #8] */
            io_write(h,(io_reg(h,31)+UINT64_C(0x8)),8,io_reg(h,8));
            io_write(h,((io_reg(h,31)+UINT64_C(0x8)))+8,8,io_reg(h,14));
            break;
        case 0x8ac90: /* e90300f9 str x9, [sp] */
            io_write(h,io_reg(h,31),8,io_reg(h,9));
            break;
        case 0x8ac94: /* 80cfc070 adr x0, #0xc687 */
            io_set(h,0,(h->base+UINT64_C(0xc687)));
            break;
        case 0x8ac98: /* 1f2003d5 nop  */

            break;
        case 0x8ac9c: /* 7a270094 bl #0x94a84 */
            io_pending(h,(h->base+UINT64_C(0x94a84)),1);
            break;
        case 0x8aca0: /* 89cec010 adr x9, #0xc670 */
            io_set(h,9,(h->base+UINT64_C(0xc670)));
            break;
        case 0x8aca4: /* 1f2003d5 nop  */

            break;
        case 0x8aca8: /* ed3b01a9 stp x13, x14, [sp, #0x10] */
            io_write(h,(io_reg(h,31)+UINT64_C(0x10)),8,io_reg(h,13));
            io_write(h,((io_reg(h,31)+UINT64_C(0x10)))+8,8,io_reg(h,14));
            break;
        case 0x8acac: /* e92300a9 stp x9, x8, [sp] */
            io_write(h,io_reg(h,31),8,io_reg(h,9));
            io_write(h,(io_reg(h,31))+8,8,io_reg(h,8));
            break;
        case 0x8acb0: /* 00d0c010 adr x0, #0xc6b0 */
            io_set(h,0,(h->base+UINT64_C(0xc6b0)));
            break;
        case 0x8acb4: /* 1f2003d5 nop  */

            break;
        case 0x8acb8: /* 73270094 bl #0x94a84 */
            io_pending(h,(h->base+UINT64_C(0x94a84)),1);
            break;
        case 0x8acbc: /* a9cdc010 adr x9, #0xc670 */
            io_set(h,9,(h->base+UINT64_C(0xc670)));
            break;
        case 0x8acc0: /* 1f2003d5 nop  */

            break;
        case 0x8acc4: /* ed3b01a9 stp x13, x14, [sp, #0x10] */
            io_write(h,(io_reg(h,31)+UINT64_C(0x10)),8,io_reg(h,13));
            io_write(h,((io_reg(h,31)+UINT64_C(0x10)))+8,8,io_reg(h,14));
            break;
        case 0x8acc8: /* e92300a9 stp x9, x8, [sp] */
            io_write(h,io_reg(h,31),8,io_reg(h,9));
            io_write(h,(io_reg(h,31))+8,8,io_reg(h,8));
            break;
        case 0x8accc: /* 80d0c050 adr x0, #0xc6de */
            io_set(h,0,(h->base+UINT64_C(0xc6de)));
            break;
        case 0x8acd0: /* 1f2003d5 nop  */

            break;
        case 0x8acd4: /* 6c270094 bl #0x94a84 */
            io_pending(h,(h->base+UINT64_C(0x94a84)),1);
            break;
        case 0x8adf8: /* e0c0c070 adr x0, #0xc617 */
            io_set(h,0,(h->base+UINT64_C(0xc617)));
            break;
        case 0x8adfc: /* 1f2003d5 nop  */

            break;
        case 0x8ae00: /* 21270094 bl #0x94a84 */
            io_pending(h,(h->base+UINT64_C(0x94a84)),1);
            break;
        case 0x8af2c: /* 1f2003d5 nop  */

            break;
        case 0x8af30: /* 8860e858 ldr x8, #0x5bb40 */
            io_set(h,8,io_read(h,(h->base+UINT64_C(0x5bb40)),8));
            break;
        case 0x8af34: /* 891241f9 ldr x9, [x20, #0x220] */
            io_set(h,9,io_read(h,(io_reg(h,20)+UINT64_C(0x220)),8));
            break;
        case 0x8af38: /* 080008cb sub x8, x0, x8 */
            io_set(h,8,(io_reg(h,0)) - (io_reg(h,8)));
            break;
        case 0x8af3c: /* 0001098b add x0, x8, x9 */
            io_set(h,0,(io_reg(h,8)) + (io_reg(h,9)));
            break;
        case 0x8af40: /* 83fcff17 b #0x8a14c */
            next=(h->base+UINT64_C(0x8a14c));
            break;
        case 0x8af70: /* c8bec030 adr x8, #0xc749 */
            io_set(h,8,(h->base+UINT64_C(0xc749)));
            break;
        case 0x8af74: /* 1f2003d5 nop  */

            break;
        case 0x8af78: /* e80300f9 str x8, [sp] */
            io_write(h,io_reg(h,31),8,io_reg(h,8));
            break;
        case 0x8af7c: /* 20bdc010 adr x0, #0xc720 */
            io_set(h,0,(h->base+UINT64_C(0xc720)));
            break;
        case 0x8af80: /* 1f2003d5 nop  */

            break;
        case 0x8af84: /* c0260094 bl #0x94a84 */
            io_pending(h,(h->base+UINT64_C(0x94a84)),1);
            break;
        case 0x8af88: /* 08bec030 adr x8, #0xc749 */
            io_set(h,8,(h->base+UINT64_C(0xc749)));
            break;
        case 0x8af8c: /* 1f2003d5 nop  */

            break;
        case 0x8af90: /* e80300f9 str x8, [sp] */
            io_write(h,io_reg(h,31),8,io_reg(h,8));
            break;
        case 0x8af94: /* 40bec030 adr x0, #0xc75d */
            io_set(h,0,(h->base+UINT64_C(0xc75d)));
            break;
        case 0x8af98: /* 1f2003d5 nop  */

            break;
        case 0x8af9c: /* ba260094 bl #0x94a84 */
            io_pending(h,(h->base+UINT64_C(0x94a84)),1);
            break;
        default:io_halt(h,4,h->pc,h->pc,0);
        }
        h->pc=next;
    }
}
int vm_sptm_io_ranges_state_at_reference(const mapper_bus*bus,U base,U entry,
    const sptm_boot_allocate_state*input,sptm_io_ranges_result*result,
    sptm_boot_allocate_state*out) {
    if(!result||!out)return 4;
    memset(result,0,sizeof(*result));
    if(!input||!bus){if(input)*out=*input;else memset(out,0,sizeof(*out));result->status=4;result->stop=result->missing=entry;return 4;}
    *out=*input;
    IOH storage={.up=bus,.base=base,.pc=entry,.entry=entry,.s=out,.r=result};IOH*h=&storage;
    h->strings=(mapper_bus){.opaque=h,.read=io_strings_read,.physical=io_strings_read,
        .write=io_strings_write,.action=io_strings_action};
    if (entry != base + 0x8a004 && entry != base + 0x8a0f8 &&
        entry != base + 0x7a604 && entry != base + 0x7a630) {
        result->status = 4;
        result->stop = result->missing = entry;
        return 4;
    }
    io_execute(h);return(int)result->status;
}

static int io_callee_reference(const mapper_bus *bus, U base, U entry,
    const sptm_boot_allocate_state *input, sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    if (!result || !out) return 4;
    memset(result, 0, sizeof(*result));
    if (input) *out = *input;
    else memset(out, 0, sizeof(*out));
    if (!bus || !input) {
        result->status = 4;
        result->stop = result->missing = entry;
        return 4;
    }
    IOH storage = {.up = bus, .base = base, .pc = entry,
                   .entry = entry, .s = out, .r = result};
    IOH *h = &storage;
    h->strings = (mapper_bus){.opaque = h, .read = io_strings_read,
        .physical = io_strings_read, .write = io_strings_write, .action = io_strings_action};
    if (!(input->known_mask & (UINT64_C(1) << 30))) {
        result->status = 5;
        result->stop = entry;
        result->missing = 30;
        return 5;
    }
    h->boundary = input->x[30];
    io_execute(h);
    return (int)result->status;
}

int vm_sptm_io_property_state_reference(const mapper_bus *bus, U base,
    const sptm_boot_allocate_state *input, sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    return io_callee_reference(bus, base, base + 0x726a0, input, result, out);
}

int vm_sptm_io_lookup_state_reference(const mapper_bus *bus, U base,
    const sptm_boot_allocate_state *input, sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    return io_callee_reference(bus, base, base + 0x72440, input, result, out);
}
