/* Independent ADT wire parser/rebuilder and HV.start publication semantics.
 * Source geometry: m1n1@1c6e5d8914628250709350418546f6bdc426f8cd
 * adt.py:10-21,537-577,784-804 and hv/__init__.py:2327-2330.
 * Also follows existing secure_dt.c/secure_dt_check.py's 8-byte node header,
 * 36-byte property header and 4-byte property alignment. No CPU/PC claim.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "sptm_adt_source.h"
#include <stdlib.h>
#include <string.h>
#include <limits.h>

typedef struct {char key[33];const uint8_t *data;size_t length;uint32_t flags;} Prop;
typedef struct Node {Prop *props;struct Node **children;size_t np,nc,offset;} Node;
typedef struct {const uint8_t *raw;size_t size,at;vm_sptm_adt_result *r;} Parse;
static uint32_t u32(const uint8_t *p)
{return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
static void put32(uint8_t *p,uint32_t v)
{for(unsigned i=0;i<4;i++)p[i]=(uint8_t)(v>>(8*i));}
static int stop(Parse *p,unsigned status,size_t offset,size_t width)
{if(!p->r->status){p->r->status=status;p->r->missing_offset=offset;p->r->missing_width=width;}return 0;}
static int need(Parse *p,size_t n)
{if(p->at>p->size||n>p->size-p->at)return stop(p,VM_ADT_MISSING_RAW,p->at,n);return 1;}
static void release(Node *n)
{if(!n)return;for(size_t i=0;i<n->nc;i++)release(n->children[i]);free(n->children);free(n->props);free(n);}
static size_t prop_index(Node *n,const char *key)
{for(size_t i=0;i<n->np;i++)if(!strcmp(n->props[i].key,key))return i;return SIZE_MAX;}
static int assign(Parse *p,Node *n,Prop value)
{
    size_t i=prop_index(n,value.key);
    if(i!=SIZE_MAX){n->props[i]=value;return 1;}
    if(n->np==SIZE_MAX/sizeof(Prop))return stop(p,VM_ADT_ALLOCATION,p->at,0);
    Prop *v=realloc(n->props,(n->np+1)*sizeof(Prop));
    if(!v)return stop(p,VM_ADT_ALLOCATION,p->at,0);
    n->props=v;n->props[n->np++]=value;return 1;
}
static int wire_key(Parse *p,char key[33],const uint8_t *raw)
{
    size_t len=32;while(len&&raw[len-1]==0)len--;
    for(size_t i=0;i<len;i++)if(!raw[i]||(raw[i]&0x80))return stop(p,VM_ADT_UNSUPPORTED_WIRE,p->at+i,1);
    memcpy(key,raw,len);key[len]=0;return 1;
}
static Node *parse_node(Parse *p,unsigned depth)
{
    if(depth>128){stop(p,VM_ADT_DEPTH,p->at,0);return NULL;}
    if(!need(p,4))return NULL;
    size_t start=p->at;uint32_t np=u32(p->raw+p->at);p->at+=4;
    if(!need(p,4))return NULL;
    uint32_t nc=u32(p->raw+p->at);p->at+=4;
    Node *n=calloc(1,sizeof(Node));
    if(!n){stop(p,VM_ADT_ALLOCATION,p->at,0);return NULL;}n->offset=start;
    for(uint32_t i=0;i<np;i++){
        Prop value={0};if(!need(p,32)||!wire_key(p,value.key,p->raw+p->at))goto fail;
        p->at+=32;
        if(!need(p,4))goto fail;
        uint32_t size=u32(p->raw+p->at);p->at+=4;value.flags=size&0x80000000u;value.length=size&0x7fffffffu;
        if(!need(p,value.length))goto fail;
        value.data=p->raw+p->at;p->at+=value.length;
        size_t pad=(4-(value.length&3))&3;
        if(!need(p,pad))goto fail;
        p->at+=pad;
        if(!assign(p,n,value))goto fail;
    }
    for(uint32_t i=0;i<nc;i++){
        Node *child=parse_node(p,depth+1);if(!child)goto fail;
        Node **children=realloc(n->children,(n->nc+1)*sizeof(Node *));
        if(!children){release(child);stop(p,VM_ADT_ALLOCATION,p->at,0);goto fail;}
        n->children=children;n->children[n->nc++]=child;
    }
    return n;
fail:release(n);return NULL;
}
static int validate(Parse *p,Node *n)
{
    size_t index=prop_index(n,"name");
    if(index==SIZE_MAX)return stop(p,VM_ADT_MISSING_NAME,n->offset,0);
    Prop *name=n->props+index;size_t len=name->length;
    while(len&&name->data[len-1]==0)len--;
    for(size_t i=0;i<len;i++)if(!name->data[i]||(name->data[i]&0x80))return stop(p,VM_ADT_UNSUPPORTED_WIRE,n->offset,0);
    for(size_t i=0;i<n->nc;i++)if(!validate(p,n->children[i]))return 0;
    return 1;
}
static int name_equal(Node *n,const char *key,size_t len)
{
    size_t i=prop_index(n,"name");if(i==SIZE_MAX)return 0;
    Prop *v=n->props+i;size_t size=v->length;while(size&&v->data[size-1]==0)size--;
    return size==len&&!memcmp(v->data,key,len);
}
static Node *lookup(Node *n,const char *path)
{
    while(*path=='/')path++;
    if(!*path)return n;
    for(;;){
        const char *end=strchr(path,'/');size_t len=end?(size_t)(end-path):strlen(path);
        size_t i;for(i=0;i<n->nc;i++)if(name_equal(n->children[i],path,len))break;
        if(i==n->nc)return NULL;
        n=n->children[i];
        if(!end)return n;
        path=end+1;while(*path=='/')path++;
        if(!*path){for(i=0;i<n->nc;i++)if(name_equal(n->children[i],"",0))return n->children[i];return NULL;}
    }
}
static int edits(Parse *p,Node *tree,const vm_sptm_adt_edit *e,size_t count)
{
    for(size_t i=0;i<count;i++){
        p->r->edit_index=i;
        if(!e[i].path||!e[i].key||strlen(e[i].key)>32)return stop(p,VM_ADT_INVALID_ARGUMENT,0,0);
        Node *n=lookup(tree,e[i].path);if(!n)return stop(p,VM_ADT_MISSING_NODE,0,0);
        size_t at=prop_index(n,e[i].key);
        if(e[i].kind==VM_ADT_DELETE){
            if(at==SIZE_MAX)return stop(p,VM_ADT_MISSING_PROPERTY,0,0);
            memmove(n->props+at,n->props+at+1,(n->np-at-1)*sizeof(Prop));n->np--;
        }else if(e[i].kind==VM_ADT_SET_RAW){
            if(e[i].length>0x7fffffffu||(!e[i].data&&e[i].length))return stop(p,VM_ADT_INVALID_ARGUMENT,0,0);
            Prop value={.data=e[i].data,.length=e[i].length,.flags=0};strcpy(value.key,e[i].key);
            if(!assign(p,n,value))return 0;
        }else return stop(p,VM_ADT_INVALID_ARGUMENT,0,0);
    }
    return 1;
}
static int measure(Parse *p,Node *n,size_t *total)
{
    if(n->np>UINT32_MAX||n->nc>UINT32_MAX||*total>SIZE_MAX-8)return stop(p,VM_ADT_UNSUPPORTED_WIRE,0,0);
    *total+=8;p->r->nodes++;p->r->properties+=n->np;
    for(size_t i=0;i<n->np;i++){
        size_t span=36+n->props[i].length+((4-(n->props[i].length&3))&3);
        if(*total>SIZE_MAX-span)return stop(p,VM_ADT_UNSUPPORTED_WIRE,0,0);
        *total+=span;
    }
    for(size_t i=0;i<n->nc;i++)if(!measure(p,n->children[i],total))return 0;
    return 1;
}
static void serialize(Node *n,uint8_t *out,size_t *at)
{
    put32(out+*at,(uint32_t)n->np);put32(out+*at+4,(uint32_t)n->nc);*at+=8;
    for(size_t i=0;i<n->np;i++){
        Prop *v=n->props+i;memcpy(out+*at,v->key,strlen(v->key));
        put32(out+*at+32,(uint32_t)v->length|v->flags);*at+=36;
        if(v->length)memcpy(out+*at,v->data,v->length);
        *at+=v->length;*at=(*at+3)&~(size_t)3;
    }
    for(size_t i=0;i<n->nc;i++)serialize(n->children[i],out,at);
}
int vm_sptm_adt_source_reference(const uint8_t *raw,size_t size,const vm_sptm_adt_edit *e,
    size_t count,const vm_sptm_adt_layout *l,vm_sptm_adt_write write,void *opaque,vm_sptm_adt_result *r)
{
    if(!r)return VM_ADT_INVALID_ARGUMENT;
    memset(r,0,sizeof(*r));
    if((!raw&&size)||(!e&&count)||!l){r->status=VM_ADT_INVALID_ARGUMENT;return r->status;}
    Parse p={.raw=raw,.size=size,.r=r};Node *tree=parse_node(&p,0);uint8_t *out=NULL;
    if(!tree)goto done;
    r->input_consumed=p.at;
    if(!validate(&p,tree))goto done;
    r->parsed=1;
    if(!edits(&p,tree,e,count))goto done;
    size_t total=0;if(!measure(&p,tree,&total))goto done;
    out=calloc(total?total:1,1);if(!out){stop(&p,VM_ADT_ALLOCATION,0,0);goto done;}
    size_t at=0;serialize(tree,out,&at);r->serialized_size=at;r->built=1;
    if(!l->known_capacity){stop(&p,VM_ADT_UNKNOWN_CAPACITY,0,0);goto done;}
    if(l->capacity>UINT64_MAX-0x3fff){stop(&p,VM_ADT_UNSUPPORTED_WIRE,0,0);goto done;}
    if(at>((l->capacity+0x3fff)&~UINT64_C(0x3fff))){stop(&p,VM_ADT_CAPACITY,0,0);goto done;}
    if(!l->known_address){stop(&p,VM_ADT_UNKNOWN_ADDRESS,0,0);goto done;}
    r->write_address=l->address;r->write_size=at;
    if(!write||!write(opaque,l->address,out,at))stop(&p,VM_ADT_PUBLICATION_PENDING,0,0);
done:free(out);release(tree);return r->status;
}
