/* TXM 21G101 ordinary root model lookup at 20E64, from the published DT
 * context. String comparisons model the original scalar and vector windows.
 * Do not prefetch the tree or use an assumed end of its backing storage. */
#include "model_bus.h"
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

typedef uint64_t U;
typedef struct {
    txm_command_read read;
    void *ctx;
    U image;
    txm_model_result *r;
    const uint8_t *component;
    jmp_buf leave;
} Bus;

static void stop(Bus *b,int rc,uint32_t pc,U address,unsigned width) {
    b->r->stop=pc;
    b->r->missing=address;
    b->r->width=width;
    longjmp(b->leave,rc);
}
static void get(Bus *b,uint32_t pc,U a,unsigned n,uint8_t *out) {
    if (b->component && a<64 && n<=64-a) {
        memcpy(out,b->component+a,n);
        return;
    }
    if (!b->read(b->ctx,pc,a,n,out)) stop(b,1,pc,a,n);
}
static uint32_t u32(Bus *b,uint32_t pc,U a) {
    uint8_t x[4];
    get(b,pc,a,4,x);
    return (uint32_t)x[0]|((uint32_t)x[1]<<8)|((uint32_t)x[2]<<16)|((uint32_t)x[3]<<24);
}
static uint8_t byte(Bus *b,uint32_t pc,U a) {
    uint8_t x;
    get(b,pc,a,1,&x);
    return x;
}

/* The comparison operands on the right are image literals shorter than
 * one vector. Their length is still obtained from the loaded image. */
static int equal(Bus *b,U a,U literal,U remaining,int bounded) {
    uint32_t mask=u32(b,bounded?0x23818:0x23718,b->image+0x5c000)-16u;
    while (remaining) {
        U aligned=(-literal)&mask;
        if ((a&15) || ((literal&15) && !aligned)) {
            uint32_t pc=(a&15)?(bounded?0x23830:0x23728):(bounded?0x238a4:0x23784);
            uint8_t left=byte(b,pc,a),right=byte(b,pc+4,literal);
            if (left!=right) return 0;
            if (!left) return 1;
            a++;literal++;remaining--;
            continue;
        }
        uint32_t pc=bounded?((!(literal&15)||remaining<=aligned)?0x238d0:0x2387c)
                           :((literal&15)?0x23760:0x237b0);
        uint8_t x[16],y[16],lanes[16];
        get(b,pc,a,16,x);
        get(b,pc+4,literal,16,y);
        int terminal=0;
        for (unsigned i=0;i<16;i++) terminal|=x[i]!=y[i] || !x[i];
        if (terminal) {
            get(b,bounded?0x23904:0x237d4,b->image+(bounded?0x23800:0x23700),16,lanes);
            unsigned first=255;
            for (unsigned i=0;i<16;i++)
                if ((!x[i] || x[i]!=y[i]) && lanes[i]<first) first=lanes[i];
            if (first>=remaining) return 1;
            if (first>=16) stop(b,2,pc,0,0);
            pc=bounded?0x23920:0x237e8;
            uint8_t left=byte(b,pc,a+first);
            return left==byte(b,pc+4,literal+first);
        }
        if (remaining<=16) return 1;
        remaining-=16;a+=16;literal+=16;
    }
    return 1;
}

static int contains(Bus *b,U model,U literal) {
    txm_command_result length;
    int rc=txm_vector_length(b->read,b->ctx,b->image,literal,&length);
    if (rc) stop(b,rc,length.stop,length.missing,length.width);
    if (!length.length) return 1;
    while (byte(b,0x23aac,model)) {
        if (equal(b,model,literal,length.length,1)) return 1;
        if (!byte(b,0x23ac8,model)) break;
        model++;
    }
    return 0;
}

static int find_key(Bus *b,U root,U bytes,U literal) {
    b->r->found=0;
    b->r->size=0;
    b->r->property=0;
    if (root>UINT64_MAX-bytes || bytes<8) stop(b,2,0x41acc,root,8);
    U end=root+bytes,cursor=root+8;
    uint32_t count=u32(b,0x41ac0,root);
    for (uint32_t i=0;i<count;i++) {
        if (cursor>end) stop(b,2,0x41b30,cursor,0);
        if (end-cursor<36) stop(b,2,0x41b58,cursor,36);
        uint32_t n=u32(b,0x41b70,cursor+32);
        if (n>end-cursor-36) stop(b,2,0x41ba4,cursor+36,n);
        b->r->properties++;
        if (equal(b,cursor,literal,UINT64_MAX,0)) {
            b->r->property=cursor+36;
            b->r->size=u32(b,0x41c24,cursor+32);
            b->r->found=1;
            return 1;
        }
        n=u32(b,0x41bd8,cursor+32);
        if (cursor>UINT64_MAX-39-n) stop(b,2,0x41afc,cursor,0);
        cursor=(cursor+39+n)&~UINT64_C(3);
        count=u32(b,0x41b14,root);
    }
    return 0;
}

static uint8_t classify(Bus *b) {
    U model=b->r->property;
    uint32_t i=0;
    for (;i<b->r->size;i++)
        if (!byte(b,0x20ed0,model+i)) break;
    if (i==b->r->size) stop(b,2,0x20fb8,model,b->r->size);
    static const unsigned sites[]={0x8860,0x8864,0x886b,0x8870,0x8876,0x887e,0x888c};
    for (unsigned j=0;j<sizeof sites/sizeof sites[0];j++) {
        b->r->families++;
        if (contains(b,model,b->image+sites[j])) return (uint8_t)j;
    }
    return 1;
}

int txm_model_bus(txm_log_state *s,unsigned char *log,U image,
                  txm_command_read read,void *ctx,txm_model_result *r) {
    if (!s || !log || !read || !r || !s->base || s->capacity<TXM_LOG_BYTES) return -1;
    *r=(txm_model_result){0};
    if (!s->dt_ready || !s->dt) {r->stop=0x20fc0;return 2;}
    Bus b={.read=read,.ctx=ctx,.image=image,.r=r};
    int rc=setjmp(b.leave);
    if (rc) return rc;
    if (find_key(&b,s->dt,s->dt_length,image+0x8837)) r->identity=classify(&b);
    else {
        if (txm_log_publish(s,log,"unable to find model property in /")) return -2;
        r->identity=1;
    }
    char text[TXM_SLOT_SIZE];
    int n=snprintf(text,sizeof text,"resolved device type identity: %u",(unsigned)r->identity);
    if (n<0 || n>=TXM_SLOT_SIZE || txm_log_publish(s,log,text)) return -2;
    r->stop=0x1b258;
    return 0;
}

/* The child walker uses the same property scanner and strcmp windows as
 * the root model lookup. 41c34 skips a node header and its properties.
 * 41d64 also skips its descendants, reloading the parent's child count
 * after each subtree, including the last one. */
static U after_properties(Bus *b,U node,U end) {
    if (node>end || end-node<8) stop(b,2,0x41c8c,node,8);
    U p=node+8;
    uint32_t count=u32(b,0x41c8c,node);
    if (!count) stop(b,3,0x41d14,node,0);
    for (uint32_t i=0;i<count;i++) {
        if (p>end || end-p<36) stop(b,2,0x41cf4,p,36);
        U n=u32(b,0x41cf4,p+32);
        U total=36+((n+3)&~UINT64_C(3));
        if (total>end-p) stop(b,2,0x41cb8,p,0);
        p+=total;
        count=u32(b,0x41cc0,node);
    }
    return p;
}

static U skip_subtree(Bus *b,U node,U end,unsigned depth) {
    if (depth>64) stop(b,3,0x41d64,node,0);
    U next=after_properties(b,node,end);
    uint32_t children=u32(b,0x41dc4,node+4);
    for (uint32_t i=0;i<children;i++) {
        next=skip_subtree(b,next,end,depth+1);
        children=u32(b,0x41de0,node+4);
    }
    return next;
}

static U lookup_path(Bus *b,U root,U end,txm_startup_metadata *r) {
    uint8_t component[64]={0};
    U p=b->image+0x8a0a,node=root;
    if (byte(b,0x418b4,p)=='/' && !byte(b,0x418c0,++p)) return node;
    for (;;) {
        unsigned n=0;
        uint8_t ch=byte(b,0x418e0,p);
        while (ch && ch!='/') {
            if (n==sizeof component-1) stop(b,3,0x41920,p,0);
            component[n++]=ch;
            ch=byte(b,0x41900,p+n);
        }
        if (!n) return node;
        p+=n+(ch=='/');
        component[n]=0;
        if (node>end || end-node<8) stop(b,2,0x41960,node,8);
        if (!u32(b,0x41960,node+4)) stop(b,3,0x41a00,node,0);
        U child=after_properties(b,node,end);
        for (uint32_t i=0;;i++) {
            if (child>=end || !find_key(b,child,end-child,b->image+0x9351))
                stop(b,3,0x41a00,child,0);
            /* SP+30 is 16-byte aligned and offsets here are relative
             * to that private 64-byte component, never a guest VA. */
            b->component=component;
            int match=equal(b,b->r->property,0,UINT64_MAX,0);
            b->component=NULL;
            if (match) break;
            if (i+1>=u32(b,0x419a8,node+4)) stop(b,3,0x41a00,node,0);
            child=skip_subtree(b,child,end,0);
            r->skipped++;
        }
        node=child;
        r->segments++;
    }
}

int txm_startup_metadata_read(const txm_cold_state *state,U image,
                             txm_command_read read,void *ctx,txm_startup_metadata *r) {
    if (!state || !r || !read || state->stop!=0x20894 || !state->table ||
        !state->log.dt_ready || !state->log.dt) return -1;
    txm_startup_metadata_init(image,r);
    return txm_startup_metadata_lookup(state,image,read,ctx,r);
}

void txm_startup_metadata_init(U image,txm_startup_metadata *r) {
    *r=(txm_startup_metadata){.range.initial={image+0x16570,0,0,0,image+0x5cb90}};
}

int txm_startup_metadata_lookup(const txm_cold_state *state,U image,
                               txm_command_read read,void *ctx,txm_startup_metadata *r) {
    if (!state || !r || !read || state->stop!=0x20894 || !state->table ||
        !state->log.dt_ready || !state->log.dt) return -1;
    Bus b={.read=read,.ctx=ctx,.image=image,.r=&r->lookup};
    int rc=setjmp(b.leave);
    if (rc) return rc;
    U root=state->log.dt;
    if (state->log.dt_length>UINT64_MAX-root) stop(&b,2,0x4188c,root,0);
    U end=root+state->log.dt_length;
    r->node=lookup_path(&b,root,end,r);
    if (!find_key(&b,r->node,end-r->node,image+0x8a4e)) stop(&b,3,0x21320,r->node,0);
    if (r->lookup.size!=16) stop(&b,3,0x2132c,r->lookup.property,16);
    txm_boot_range *range=&r->range;
    range->property_offset=r->lookup.property-root;
    get(&b,0x212d8,r->lookup.property+8,8,(uint8_t *)&range->bytes);
    range->rounded=(range->bytes+0x3fff)&~UINT64_C(0x3fff);
    if (range->rounded<range->bytes) stop(&b,3,0x21360,0,0);
    get(&b,0x212f0,r->lookup.property,8,(uint8_t *)&range->physical);
    if (!range->physical) stop(&b,3,0x21368,0,0);
    if (!range->rounded) stop(&b,3,0x21370,0,0);
    if ((range->physical&0x3fff) || range->physical>UINT64_MAX-range->rounded)
        stop(&b,3,0x212fc,0,0);
    r->lookup.stop=0x1cf9c;
    return 0;
}
