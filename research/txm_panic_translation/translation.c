/* SPTM d7b130b0-aa5f-3650-9f39-44c9a423826e, 0x87a74..0x87b68.
 * Addresses are guest u64 values. Callbacks retain target memory/service faults.
 * PACIBSP/RETAB and CPU registers belong to the instruction executor.
 */
#include <stdint.h>

#define S UINT64_C(0xfffffff027000000)
typedef struct {
    void *context;
    int (*read)(void *, uint64_t pc, uint64_t address, unsigned width, uint64_t *);
    int (*acquire)(void *, uint64_t pc, uint64_t address, unsigned width, uint64_t *);
    int (*resolve)(void *, uint64_t physical, uint64_t *metadata);
    int (*walk)(void *, uint64_t metadata, uint64_t va, unsigned level,
                uint64_t previous_out, uint64_t page_out, uint64_t *pte_address);
    int (*diagnostic)(void *, uint64_t format, uint64_t argument);
} Translation;

/* Nonzero is the exact callback stop; output is published only on success. */
int sptm_virtual_to_physical(Translation *t, uint64_t va, uint64_t *physical)
{
    uint64_t flags, count, row, base, pages, end, pa, root, metadata, pte_address, pte;
    int stop;
#define READ(pc, address, width, out) do { \
    stop=t->read(t->context,S+(pc),(address),(width),&(out)); if(stop)return stop; \
} while(0)
    stop=t->acquire(t->context,S+0x87a94,S+0xa53f8,8,&flags);
    if(stop)return stop;
    if (!(flags & 0x100)) {
        READ(0x87b3c,S+0x59220,8,base);
        READ(0x87b44,S+0x5bb40,8,pa);
        *physical=pa+(va-base);
        return 0;
    }
    READ(0x87aa0,S+0xa5a58,4,count);
    for(row=S+0xa5a70;count;--count,row+=24) {
        READ(0x87ac0,row-8,8,base);
        if(base>va)continue;
        READ(0x87acc,row,4,pages);
        end=base+(pages<<14);
        if(end<=va)continue;
        READ(0x87adc,row-16,8,pa);
        *physical=pa+(va-base);
        return 0;
    }
    READ(0x87af0,S+0x5bb30,8,root);
    stop=t->resolve(t->context,root,&metadata);
    if(stop)return stop;
    stop=t->walk(t->context,metadata,va,3,0,0,&pte_address);
    if(stop)return stop;
    READ(0x87b0c,pte_address,8,pte);
    if((pte&3)!=3)return t->diagnostic(t->context,S+0xd350,S+0xd391);
    *physical=(pte&UINT64_C(0xfffffffff000))+(va&0x3fff);
    return 0;
#undef READ
}

/* Dense-frame branch of 8c08c; 74 requests its sparse-frame implementation. */
int sptm_dense_frame_metadata(Translation *t, uint64_t physical, uint64_t *metadata)
{
    uint64_t lo, hi, base;
    int stop;
#define READ(pc, address, width, out) do { \
    stop=t->read(t->context,S+(pc),(address),(width),&(out)); if(stop)return stop; \
} while(0)
    READ(0x8c0a4,S+0x5bb40,8,lo);
    READ(0x8c0ac,S+0x5bb48,8,hi);
    if(physical<lo || physical>=hi)return 74;
    READ(0x8c140,S+0x594e0,8,base);
    *metadata=base+(uint64_t)(uint32_t)((physical-lo)>>14)*16;
    return 0;
#undef READ
}

/* 86694's direct/region mapping. Sparse mapping is service 8d558 (stop 75). */
static int table_virtual(Translation *t, uint64_t physical, int later, uint64_t *va)
{
    uint64_t flags, count, row, lo, pages, mapped, base;
    int stop;
#define READ(pc, address, width, out) do { \
    stop=t->read(t->context,S+(pc),(address),(width),&(out)); if(stop)return stop; \
} while(0)
    stop=t->acquire(t->context,S+(later?0x86850:0x86708),S+0xa53f8,8,&flags);
    if(stop)return stop;
    if(flags&0x100) {
        READ(later?0x86858:0x86714,S+0xa5a58,4,count);
        for(row=S+0xa5a68;count;--count,row+=24) {
            READ(later?0x86878:0x86734,row-8,8,lo);
            if(physical<lo)continue;
            READ(later?0x86884:0x86740,row+8,4,pages);
            if(lo+(pages<<14)<=physical)continue;
            READ(later?0x86894:0x86750,row,8,mapped);
            *va=physical-lo+mapped;
            return 0;
        }
        return 75;
    }
    READ(later?0x868e4:0x86798,S+0x5bb40,8,lo);
    READ(later?0x868ec:0x867a0,S+0x59220,8,base);
    *va=physical-lo+base;
    return 0;
#undef READ
}

/* Executable readable 86694 path used by 87a74 (level=3, optional outputs=0).
 * 76 requests the optional-output branches; 77/78/79 are actual diagnostics.
 */
int sptm_panic_table_walk(Translation *t, uint64_t metadata, uint64_t va,
                        unsigned requested, uint64_t previous_out,
                        uint64_t page_out, uint64_t *pte_address)
{
    uint64_t selector, descriptor, level, base, pa_base, physical, table;
    uint64_t layers, layer, shift, mask, address, pte, next, kind, next_level;
    unsigned pc;
    int stop, later=0;
    if(previous_out || page_out)return 76;
#define READ(pc, address, width, out) do { \
    stop=t->read(t->context,S+(pc),(address),(width),&(out)); if(stop)return stop; \
} while(0)
    READ(0x866cc,metadata+10,1,selector);
    READ(0x866d8,S+0x5c758+selector*8,8,descriptor);
    READ(0x866dc,descriptor+0x38,1,level);
    READ(0x866e4,S+0x594e0,8,base);
    READ(0x866f0,S+0x5bb40,8,pa_base);
    physical=(((metadata-base)<<10)&UINT64_C(0x3fffffffc000))+pa_base;
    stop=table_virtual(t,physical,0,&table);
    if(stop)return stop;
    if(level&0xfc) { *pte_address=0; return 0; }
    for(;;) {
        pc=later?0x868b4:0x867bc;
        READ(pc,descriptor,8,layers);
        layer=layers+level*56;
        READ(pc+12,layer+16,8,shift);
        READ(pc+12,layer+24,8,mask);
        address=table+(uint64_t)(uint32_t)((va&mask)>>(shift&63))*8;
        READ(pc+28,address,8,pte);
        if(level==requested) { *pte_address=address; return 0; }
        if((pte&3)!=3)return 77;
        physical=pte&UINT64_C(0xfffffffff000);
        stop=t->resolve(t->context,physical,&next);
        if(stop)return stop;
        READ(0x86824,next+2,1,kind);
        if(!((kind>=19 && kind<=22) || kind==9))return 78;
        stop=t->resolve(t->context,physical,&next);
        if(stop)return stop;
        READ(0x86840,next+4,1,next_level);
        if((uint32_t)next_level!=(uint32_t)(level+1))return 79;
        stop=table_virtual(t,physical,1,&table);
        if(stop)return stop;
        if(++level==4) { *pte_address=0; return 0; }
        later=1;
    }
#undef READ
}
