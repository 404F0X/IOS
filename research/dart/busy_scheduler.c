/* Readable continuation of the retained request9 BUSY scheduler path.
 * This models software function-ABI state; it supplies no device completion.
 */
#include <stdint.h>
#include <string.h>

#define S UINT64_C(0xfffffff027000000)
#define CTX UINT64_C(0x78000000)
#define STACK UINT64_C(0x50000000)

struct frame { uint64_t x[31], sp, pc, nzcv; };
struct write { uint64_t address, value; uint32_t size, reserved; };
struct result { uint32_t count, reserved; struct write writes[24]; };

static uint64_t load(const uint8_t *p, unsigned n) {
    uint64_t value=0;
    for (unsigned i=0;i<n;i++) value|=(uint64_t)p[i]<<(8*i);
    return value;
}

static void store(uint8_t *p, uint64_t address, unsigned n, uint64_t value,
                  struct result *out) {
    struct write *w=&out->writes[out->count++];
    w->address=address;w->size=n;w->value=value;
    for (unsigned i=0;i<n;i++) p[i]=(uint8_t)(value>>(8*i));
}

static void save_pair(uint8_t *stack, uint64_t sp, unsigned offset,
                      uint64_t a, uint64_t b, struct result *out) {
    store(stack+sp-STACK+offset,sp+offset,8,a,out);
    store(stack+sp-STACK+offset+8,sp+offset+8,8,b,out);
}

static void restore_pair(struct frame *f, const uint8_t *stack,
                         unsigned offset, unsigned a, unsigned b) {
    f->x[a]=load(stack+f->sp-STACK+offset,8);
    f->x[b]=load(stack+f->sp-STACK+offset+8,8);
}

/* Failure from the single-iteration poll releases the scheduler lock and
 * returns false, leaving the outer owner and queued/in-flight bits intact.
 */
int dart_busy_scheduler_return(struct frame *f, uint8_t *ctx, uint8_t *stack,
                               struct result *out) {
    memset(out,0,sizeof(*out));
    if (f->pc!=S+0x7acbc || !(f->x[0]&1) || f->x[19]!=CTX) return 1;
    f->x[0]=0;f->x[8]=CTX+0xa4a;
    store(ctx+0xa4a,CTX+0xa4a,1,0,out);
    restore_pair(f,stack,0x50,29,30);
    restore_pair(f,stack,0x40,20,19);
    restore_pair(f,stack,0x30,22,21);
    f->sp+=0x60;f->pc=f->x[30];
    return 0;
}

/* The enclosing recovery routine retries a false scheduler return.  This
 * retained input has no in-flight command and selects poll declaration zero.
 * Its pre-command TLB_OP value is still BUSY; the next counter is unknown.
 */
int dart_busy_scheduler_retry(struct frame *f, uint8_t *ctx, uint8_t *stack,
                              const uint8_t *declaration, uint32_t busy,
                              struct result *out) {
    memset(out,0,sizeof(*out));
    if (f->pc!=S+0x7ab34 || f->x[0] || f->x[19]!=CTX || ctx[0xa48]==2 ||
        ctx[0xa4a] || load(ctx+0xa8e,2) || !load(ctx+0xa2c,4) ||
        !(busy&UINT32_C(0x80000000)) || load(declaration+0x18,4)!=0) return 1;
    f->x[0]=CTX;f->x[1]=0;f->x[30]=S+0x7ab34;
    f->sp-=0x60;
    save_pair(stack,f->sp,0x30,f->x[22],f->x[21],out);
    save_pair(stack,f->sp,0x40,f->x[20],f->x[19],out);
    save_pair(stack,f->sp,0x50,f->x[29],f->x[30],out);
    f->x[29]=f->sp+0x50;
    store(ctx+0xa4a,CTX+0xa4a,1,1,out);
    f->x[20]=0;f->x[21]=0;f->x[22]=0;
    f->x[0]=CTX;f->x[1]=0;f->x[2]=0;f->x[3]=1;
    f->x[30]=S+0x7acbc;
    f->sp-=0x80;
    save_pair(stack,f->sp,0x40,f->x[24],f->x[23],out);
    save_pair(stack,f->sp,0x50,f->x[22],f->x[21],out);
    save_pair(stack,f->sp,0x60,f->x[20],f->x[19],out);
    save_pair(stack,f->sp,0x70,f->x[29],f->x[30],out);
    f->x[29]=f->sp+0x70;
    f->x[8]=load(declaration,8);f->x[9]=1;f->x[10]=0;f->x[11]=0;
    f->x[12]=CTX+8;f->x[13]=UINT64_C(1000000000);
    uint64_t duration=load(declaration+0x10,8);
    f->x[14]=duration/UINT64_C(1000000000);
    f->x[15]=duration%UINT64_C(1000000000);
    f->x[16]=1;f->x[17]=busy;
    f->nzcv=UINT64_C(0x20000000); /* nonzero instance count compared with 0 */
    f->pc=S+0x7b1b8;
    return 0;
}
