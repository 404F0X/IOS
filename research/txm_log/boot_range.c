/* Normal TXM startup after array publication. Only the runtime ADT metadata
 * is read. Stop before the next service, without consuming image contents. */
#include "cold.h"
#include <string.h>

typedef struct {
    uint64_t initial[5], backing, physical, bytes, rounded, property_offset;
} txm_boot_range;

typedef struct {
    const unsigned char *p;
    size_t left;
} reader;

static const unsigned char *take(reader *r,size_t n) {
    if (n>r->left) return NULL;
    const unsigned char *p=r->p;
    r->p+=n;
    r->left-=n;
    return p;
}
static uint32_t word(const unsigned char *p) {
    uint32_t v;
    memcpy(&v,p,4);
    return v;
}

typedef struct {
    uint32_t children;
    const unsigned char *name,*value;
    uint32_t name_size,size;
} node;

static int parse(reader *r,node *n) {
    const unsigned char *head=take(r,8);
    if (!head) return -1;
    *n=(node){.children=word(head+4)};
    for (uint32_t remaining=word(head);remaining;--remaining) {
        const unsigned char *h=take(r,36);
        if (!h) return -1;
        uint32_t len=word(h+32);
        const unsigned char *v=take(r,((size_t)len+3)&~(size_t)3);
        if (!v) return -1;
        if (!memcmp(h,"name",5)) { n->name=v; n->name_size=len; }
        if (!memcmp(h,"TrustCache",11)) { n->value=v; n->size=len; }
    }
    return 0;
}

/* Consume preceding siblings including their subtrees, never descend
 * through a different parent solely because a property name matches. */
static int child(reader *r,node *parent,const char *name) {
    size_t len=strlen(name)+1;
    for (uint32_t i=parent->children;i;i--) {
        node item;
        if (parse(r,&item)) return -1;
        if (item.name_size>=len && !memcmp(item.name,name,len)) {
            *parent=item;
            return 0;
        }
        uint64_t pending=item.children;
        while (pending) {
            if (parse(r,&item)) return -1;
            pending=pending-1+item.children;
        }
    }
    return -1;
}

int txm_boot_range_read(const txm_cold_state *s,uint64_t image,const unsigned char *tree,
                        size_t available,txm_boot_range *out) {
    if (!s || !out || !tree || !s->log.dt_ready || !s->log.dt ||
        s->stop!=0x20894 || !s->table) return -1;
    *out=(txm_boot_range){.initial={image+0x16570,0,0,0,image+0x5cb90}};
    reader r={tree,available<s->log.dt_length ? available : s->log.dt_length};
    node n;
    if (parse(&r,&n) || child(&r,&n,"chosen") || child(&r,&n,"memory-map") ||
        !n.value || n.size!=16) return -2;
    out->property_offset=(uint64_t)(n.value-tree);
    memcpy(&out->physical,n.value,8);
    memcpy(&out->bytes,n.value+8,8);
    out->rounded=(out->bytes+0x3fff)&~UINT64_C(0x3fff);
    /* This projection covers the ordinary range reaching the next call.
     * Other results need a separate diagnostic path. */
    if (!out->physical || (out->physical&0x3fff) || out->rounded<out->bytes ||
        out->rounded<=3 || out->physical>UINT64_MAX-out->rounded) return -3;
    return 0;
}
