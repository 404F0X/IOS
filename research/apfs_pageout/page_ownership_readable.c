/* Independent semantic preconditions of21G101's actual startup handoff.
 * This layer stops at the real diagnostic/callee boundary. A caller must
 * execute the named metadata/map writer before treating any page as XNU-owned.
 * PAC frames and strcmp's vector implementation belong to the raw ISA check.
 */
#include <stdint.h>
#include <string.h>

typedef uint64_t u64;
typedef struct { void *context; int (*read)(void *,u64,void *,u64); } memory;
typedef struct {
    u64 stop_pc, format, detail, name, flags, matches;
    u64 physical, pages, old_kind, new_kind;
} result;

static int load(memory *m,u64 a,unsigned n,u64 *v) {
    uint8_t bytes[8]={0}; *v=0;
    if (m->read(m->context,a,bytes,n)) return -1;
    for(unsigned i=0;i<n;++i) *v|=(u64)bytes[i]<<(i*8);
    return 0;
}
static int same_string(memory *m,u64 a,u64 b,int *equal) {
    for(;;++a,++b) {
        u64 x,y;
        if(load(m,a,1,&x)||load(m,b,1,&y)) return -1;
        if(x!=y || !x) { *equal=x==y; return 0; }
    }
}

/* The actual884c8 name lookup. A successful lookup returns87b68 as a
 * required service boundary, never installs a type byte or mapping result. */
int page_ownership_named_writer(memory *m,u64 base,u64 name,u64 old_kind,u64 new_kind,result *r) {
    memset(r,0,sizeof(*r)); r->name=name;r->old_kind=old_kind;r->new_kind=new_kind;
    if(load(m,base+0xa53f8,8,&r->flags)) return -1;
    if(!(r->flags&0x100)) {r->stop_pc=base+0x94a44;r->format=base+0xcbaa;return 1;}
    if(r->flags&0x20000) {r->stop_pc=base+0x94a44;r->format=base+0xcbf5;return 1;}
    if(!name) {r->stop_pc=base+0x94a84;r->format=base+0xcfc5;return 1;}
    if(new_kind>0x36) {r->stop_pc=base+0x94a84;r->format=base+0xcdc9;return 1;}
    u64 count,chosen=0;
    if(load(m,base+0xa5410,4,&count)) return -1;
    for(u64 i=0;i<count;++i) {
        u64 row=base+0xa5418+i*40,pointer;int eq;
        if(load(m,row,8,&pointer)||same_string(m,name,pointer,&eq)) return -1;
        if(eq) {chosen=row;++r->matches;}
    }
    if(!chosen) {
        r->stop_pc=base+0x94a84;r->format=base+0xd069;r->detail=base+0xd04d;return 1;
    }
    if(load(m,chosen+16,8,&r->physical)||load(m,chosen+32,4,&r->pages)) return -1;
    r->stop_pc=base+0x87b68;return 2;
}

int page_ownership_txm_handshake(memory *m,u64 base,result *r) {
    memset(r,0,sizeof(*r));
    if(load(m,base+0xa53f8,8,&r->flags)) return -1;
    if(r->flags&0x4000) {r->stop_pc=base+0x94a44;r->format=base+0xcbf5;return 1;}
    /* 76324/2c/30 manufacture this named request before the real BL884c8.
     * Only after that function returns does7633c publish bit14 with LDSETL. */
    return page_ownership_named_writer(m,base,base+0x6971,33,5,r);
}

int page_ownership_handoff_precondition(memory *m,u64 base,u64 first_available,result *r) {
    (void)first_available;memset(r,0,sizeof(*r));
    if(load(m,base+0xa53f8,8,&r->flags)) return -1;
    if(!(r->flags&0x4000)) {r->stop_pc=base+0x94a44;r->format=base+0x6ab4;return 1;}
    /* Remain at the actual release-RMW operand prefix: bit15 and all later
     * writes must execute under the real ordered-memory protocol. */
    r->stop_pc=base+0x75cec;return 2;
}

/* Real73e18 ->72858 input to73e60/74/7c's TXM-rx kind33 descriptor
 * publisher. Parse the existing Apple DT memory-map node as named fields,
 * independently of the target's strcmp/726a0 instruction implementation. */
int page_ownership_txm_descriptor_source(memory *m,u64 base,result *r) {
    memset(r,0,sizeof(*r));r->name=base+0x6971;r->new_kind=33;
    u64 node,count,cursor;
    if(load(m,base+0xa53f8,8,&r->flags)||load(m,base+0x586f8,8,&node)) return -1;
    if(!node) {r->stop_pc=base+0x94a84;r->format=base+0x6b1e;return 1;}
    if(load(m,node,4,&count)) return -1;
    cursor=node+8;
    for(u64 i=0;i<count;++i) {
        char name[32];u64 size;
        if(m->read(m->context,cursor,name,32)||load(m,cursor+32,4,&size)) return -1;
        if(size>>31) return -2; /* This accepted DT has projected loader lengths. */
        if(!memcmp(name,"TXM-rx\0",7)) {
            ++r->matches;r->physical=cursor+36;r->pages=size;
            r->stop_pc=base+0x728a4;return 2;
        }
        cursor=(cursor+36+size+3)&~UINT64_C(3);
    }
    r->stop_pc=base+0x94a44;r->format=base+0x6b34;r->detail=UINT64_C(0xffffffff);
    return 1;
}
