/* Structured74A6C..74D38 runtime range publication. Actual bounded DT
 * traversal and required-query diagnostics call the existing C bodies. */
#include "sptm_boot_runtime_blobs.h"
#include "sptm_debug_header.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define S(x) (h->base + UINT64_C(0x##x))
typedef struct {
    const mapper_bus *bus;
    sptm_boot_runtime_blobs_result *r;
    service_table_invoke_fn invoke;
    void *opaque;
    unsigned profile;
    U base,nzcv;
    jmp_buf escape;
} H;

static void halt(H *h, unsigned status, U pc, U address, U width) {
    h->r->status = status; h->r->stop = pc;
    h->r->missing = address; h->r->width = width;
    longjmp(h->escape, 1);
}
static U get(H *h, U pc, U address, unsigned width) {
    U value = 0;
    if (!h->bus || !h->bus->read ||
        !h->bus->read(h->bus->opaque, pc, address, width, &value))
        halt(h, 1, pc, address, width);
    h->r->reads++;
    return width < 8 ? value & ((UINT64_C(1) << (8 * width)) - 1) : value;
}
static void put(H *h, U pc, U address, unsigned width, U value) {
    if (width < 8) value &= (UINT64_C(1) << (8 * width)) - 1;
    if (!h->bus || !h->bus->write ||
        !h->bus->write(h->bus->opaque, pc, address, width, value))
        halt(h, 2, pc, address, width);
    h->r->writes++;
}
static void pair(H *h, U pc, U address, U a, U b) {
    put(h, pc, address, 8, a); put(h, pc, address + 8, 8, b);
}
static void pending(H *h, U pc, U target, U format) {
    service_table_call *p = &h->r->pending;
    *p = (service_table_call){.pc=pc, .target=target, .arguments={format},
        .defined_argument_mask=1, .return_pc=pc+4};
    h->r->value = format;
    service_table_callee_result r = {.status=4, .stop=target, .missing=target};
    if (h->invoke) h->invoke(h->opaque, p, &r);
    halt(h, r.status ? r.status : 4, r.stop ? r.stop : target,
        r.missing ? r.missing : target, r.width);
}
static U query(H *h, const U caller[31], U sp, U entry, U pc,
    const U args[6], unsigned required) {
    U x[31]; memcpy(x, caller, sizeof(x));
    for (unsigned i=0; i<6; i++) x[i] = args[i];
    x[19] = S(6a10); /* Required BootArgs name; optional paths set theirs. */
    if (!required) x[19] = args[1];
    x[30] = pc + 4;
    sptm_debug_header_result child;
    if (required) h->r->required_queries++; else h->r->optional_queries++;
    vm_sptm_debug_header_at_reference(h->bus, h->base, entry, x, sp, pc+4,
        h->profile, h->invoke, h->opaque, &child);
    h->r->reads += child.reads; h->r->writes += child.writes;
    h->r->actions += child.actions; h->r->value = child.value;
    if (child.status) {
        h->r->pending = child.pending;
        halt(h, child.status, child.stop, child.missing, child.width);
    }
    return child.value;
}
static void phase(H *h, const U x[31], U sp, U pc) {
    if (get(h, pc, x[28], 8) & 0x80) {
        pair(h, S(75148), sp, S(cc20), 0x80);
        pending(h, S(75154), S(94a44), S(cbf5));
    }
}
static U compare32(U a,U b){uint32_t x=(uint32_t)a,y=(uint32_t)b,z=x-y;return ((U)(z>>31)<<3)|((z==0)<<2)|((x>=y)<<1)|((((x^y)&(x^z))>>31)&1);}
static void append(H *h, U sp, U read_pc, U write_pc, U name_pc,
    U name, U physical, uint32_t pages, unsigned kind, unsigned flags) {
    U count = get(h, read_pc, S(a5410), 4); h->r->count = count;
    h->nzcv=compare32(count,40);
    if (count >= 40) {
        put(h, S(75160), sp, 8, S(cfd6));
        pending(h, S(7516c), S(94a84), S(d012));
    }
    put(h, write_pc, S(a5410), 4, count+1); h->r->count = count+1;
    U row = S(a5418) + count*40; h->r->descriptor = row;
    put(h, name_pc, row, 8, name);
    put(h, name_pc+8, row+8, 1, kind);
    put(h, name_pc+12, row+16, 8, physical);
    put(h, name_pc+16, row+32, 4, pages);
    put(h, name_pc+20 + (flags ? 4 : 0), row+36, 1, flags);
    h->r->appended++;
}
static void bootargs(H *h, const U x[31], U sp) {
    U args[6] = {S(6a10), 1, x[2], x[3], x[4], x[5]};
    U payload = query(h, x, sp, S(72858), S(74a7c), args, 1);
    if (!payload) { h->r->skipped++; return; }
    U physical = get(h, S(74a84), payload, 8);
    U length = get(h, S(74a84), payload+8, 8);
    phase(h, x, sp, S(74a88));
    uint32_t pages = (uint32_t)((length + UINT64_C(0x3fff)) >> 14);
    if (!pages) pending(h, S(74aa8), S(94a84), S(cf9d));
    append(h, sp, S(74ba4), S(74bb4), S(74bc8), S(6a10),
        physical, pages, 11, 0);
}
static void optional(H *h, const U x[31], U sp, U pc, U name) {
    U node = get(h, pc, x[22]+0x6f8, 8);
    if (!node) pending(h, S(75178), S(94a84), S(6b1e));
    U out = x[29]-0x58, sizeout = sp+0x60;
    put(h, pc+8, out, 8, 0); put(h, pc+12, sizeout, 4, 0);
    U wrapper = get(h, pc+16, x[20]+0x9a0, 8);
    U base = get(h, pc+20, wrapper, 8), size = get(h, pc+20, wrapper+8, 8);
    U args[6] = {node, name, out, sizeout, base, size};
    U rc = query(h, x, sp, S(726a0), pc+0x2c, args, 0);
    h->nzcv=compare32(rc,1);
    if ((unsigned)rc != 1) { h->r->skipped++; return; }
    U bytes = get(h, pc+0x38, sizeout, 4);
    h->nzcv=compare32(bytes,16);
    if (bytes != 16) {
        pair(h, S(75184), sp+8, name, bytes);
        put(h, S(75188), sp, 8, S(6b5e));
        pending(h, S(75194), S(94a84), S(8146));
    }
    U payload = get(h, pc+0x44, out, 8);
    if (!payload) { h->r->skipped++; return; }
    U physical = get(h, pc+0x4c, payload, 8);
    U length = get(h, pc+0x4c, payload+8, 8);
    phase(h, x, sp, pc+0x50);
    uint32_t pages = (uint32_t)((length + UINT64_C(0x3fff)) >> 14);
    if (!pages) { h->r->skipped++; return; }
    append(h, sp, pc+0x6c, pc+0x7c, pc+0x90, name,
        physical, pages, 0x33, 6);
}

int vm_sptm_boot_runtime_blobs_state_at_reference(const mapper_bus *bus,U base,U entry,
 const U registers[31],U sp,U return_pc,unsigned profile,
 service_table_invoke_fn invoke,void *opaque,sptm_boot_runtime_blobs_result *r,
 sptm_boot_runtime_blobs_state *state){
 (void)return_pc;if(!r)return 4;
 if(state)memset(state,0,sizeof(*state));
 memset(r,0,sizeof(*r));H storage={.bus=bus,.r=r,.invoke=invoke,.opaque=opaque,.profile=profile,.base=base};H*h=&storage;
 U x[31]={0};if(registers)memcpy(x,registers,sizeof(x));r->value=x[0];
 if(!setjmp(h->escape)){
  if(profile!=7&&profile!=8)halt(h,3,entry,profile,0);
  if(entry!=S(74a6c))halt(h,4,entry,entry,0);
  bootargs(h,x,sp);
  optional(h,x,sp,S(74be0),S(6a19));
  optional(h,x,sp,S(74c8c),S(6a33));
  r->stop=S(74d38);
 }
 if(state&&!r->status){memcpy(state->x,x,sizeof(x));state->x[0]=r->value;state->x[19]=S(6a33);state->known_mask=UINT64_C(0x3ff80001);state->sp=sp;state->nzcv=h->nzcv;state->sp_known=state->nzcv_known=1;}
 return (int)r->status;
}
int vm_sptm_boot_runtime_blobs_at_reference(const mapper_bus *bus,U base,U entry,
 const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,
 void *opaque,sptm_boot_runtime_blobs_result *r){
 return vm_sptm_boot_runtime_blobs_state_at_reference(bus,base,entry,x,sp,ret,profile,invoke,opaque,r,0);
}
int vm_sptm_boot_runtime_blobs_reference(const mapper_bus *bus,U entry,
 const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,
 void *opaque,sptm_boot_runtime_blobs_result *r){
 return vm_sptm_boot_runtime_blobs_at_reference(bus,UINT64_C(0xfffffff027000000),entry,x,sp,ret,profile,invoke,opaque,r);
}
