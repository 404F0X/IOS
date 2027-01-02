/* Independent model of this CPU0 component and uncontended registry rwlocks.
 * Thread construction itself reuses initializer_registry_thread.c unchanged.
 * These functions operate on comparison buffers, not on the native Bus. */
#include <stdint.h>
#include <string.h>

static uint32_t get32(const uint8_t *p) { uint32_t v; memcpy(&v,p,4); return v; }
static void put16(uint8_t *p,uint16_t v) { memcpy(p,&v,2); }
static void put32(uint8_t *p,uint32_t v) { memcpy(p,&v,4); }
static void put64(uint8_t *p,uint64_t v) { memcpy(p,&v,8); }

/* Original814f730..814f818,814f998..814f9a4,7fc5a44..7fc5a64. */
void ane_start_context_cpu(const uint8_t initial[0x430],
    const uint8_t constant[16],uint64_t thread,uint8_t cpu[0x430])
{
    memcpy(cpu,initial,0x430);
    put16(cpu+2,0);put64(cpu+0xc8,0);put32(cpu+0x44,0);
    memset(cpu+0x48,0,16);put64(cpu+0x108,UINT64_MAX);
    put64(cpu+0x158,UINT64_C(0xfffffe000ab28000));
    put64(cpu+0x160,0);put64(cpu+0x98,0);
    memset(cpu+0xa0,0,16);put32(cpu+0xc0,0);memset(cpu+0xb0,0,16);
    put64(cpu+0x1b8,0);put32(cpu+0x1c4,0);put32(cpu+0x1c0,0);
    put32(cpu+0x40,UINT32_C(0x80000000));
    memset(cpu+0x80,0,16);put64(cpu+0x90,0);memset(cpu+0x70,0,16);
    put32(cpu+0x1d4,UINT32_C(0x50535553));memset(cpu+0x1d8,0,16);
    memset(cpu+0x178,0,16);memset(cpu+0x188,0,16);memset(cpu+0x198,0,32);
    put32(cpu+0x2d8,UINT32_MAX);put64(cpu+0x2e8,0);
    put32(cpu+0x2f0,0);put64(cpu+0x2f8,0);memset(cpu+0x1e8,0,16);
    memcpy(cpu+0x1f8,constant,16);
    put16(cpu,0); /* Explicit original CPU0 number publisher. */
    put64(cpu+0x28,thread); /* Original machine_set_current_thread store. */
}

/* op1=exclusive acquire,2=shared acquire,3=done.  Return0 for the actual
 * uncontended path; negative values identify a slow/native dependency.
 * Bits and offsets come from802dc10/802dcbc/802e72c target instructions;
 * public kern/lock_rw.c supplies the readable lock/owner/count concepts. */
int ane_start_context_rwlock(uint8_t lock[16],uint8_t thread[0x578],unsigned op)
{
    uint32_t state=get32(lock+8);
    uint32_t count=get32(thread+0x204);
    const uint32_t ctid=get32(thread+0x4a0);
    const int sleepable=(state & UINT32_C(0x400000))!=0;

    if (op==1 || op==2) {
        if (!sleepable && get32(thread+0x1a8)==0) return -1;
        if (state & (op==1 ? UINT32_C(0xdffff) : UINT32_C(0xd0000))) return -2;
        if (sleepable) put32(thread+0x204,count+1);
        if (op==1) {
            put32(lock+8,state|UINT32_C(0x80000));
            put32(lock+12,ctid);
        } else {
            put32(lock+8,state+1);
        }
        return 0;
    }
    if (op!=3) return -3;
    if (state & UINT32_C(0x310000)) return -4; /* interlock/waiters */
    if ((state & UINT32_C(0xffff))!=0) {
        put32(lock+8,state-1);
    } else if (state & UINT32_C(0x40000)) {
        put32(lock+12,0);put32(lock+8,state&~UINT32_C(0x40000));
    } else if (state & UINT32_C(0x80000)) {
        put32(lock+12,0);put32(lock+8,state&~UINT32_C(0x80000));
    } else {
        return -5;
    }
    if (sleepable) {
        if (count==0) return -6;
        put32(thread+0x204,count-1);
        if (count==1 && (thread[0x1e9]&4)!=0) return -7;
    }
    return 0;
}
