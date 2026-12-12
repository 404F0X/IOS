/* Source-driven HV._remove_oslog (m1n1@1c6e5d8:1804-1821).
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Reuse the existing private wire tree implementation without changing its
 * public API. Rename its exported entry so this file can link beside it. */
#include "sptm_adt_oslog_source.h"
#define vm_sptm_adt_source_reference vm_sptm_adt_oslog_wire_component
#include "sptm_adt_source.c"
#undef vm_sptm_adt_source_reference

typedef struct Buffer {uint8_t *data;struct Buffer *next;} Buffer;
typedef struct {Parse p;vm_sptm_adt_oslog_result *r;Buffer *buffers;} Oslog;
static uint8_t *new_bytes(Oslog *h,size_t length)
{
    Buffer *b=malloc(sizeof(Buffer));uint8_t *data=malloc(length?length:1);
    if(!b||!data){free(b);free(data);stop(&h->p,VM_ADT_ALLOCATION,0,0);h->r->status=VM_OSLOG_WIRE_PENDING;return NULL;}
    b->data=data;b->next=h->buffers;h->buffers=b;return data;
}
static void free_buffers(Buffer *b)
{while(b){Buffer *next=b->next;free(b->data);free(b);b=next;}}
static int string_value(const Prop *v)
{
    if(!v->length||v->data[v->length-1])return 0;
    for(size_t i=0;i+1<v->length;i++){
        if(v->flags&0x80000000u){if(!v->data[i]||(v->data[i]&0x80))return 0;}
        else if(v->data[i]<0x20||v->data[i]>0x7e)return 0;
    }
    return 1;
}
static int oslog_fail(Oslog *h,unsigned status,Node *node)
{h->r->status=status;h->r->error_node_offset=node->offset;return 0;}
static int transform_node(Oslog *h,Node *node)
{
    size_t ni=prop_index(node,"segment-names");
    if(ni==SIZE_MAX)return 1; /* Original hasattr skips this node. */
    Prop *names=node->props+ni;
    if(!string_value(names))return oslog_fail(h,VM_OSLOG_NAMES_TYPE,node);
    size_t length=names->length-1,start=0,end=0,index=0;int found=0;
    for(;;){
        end=start;while(end<length&&names->data[end]!=';')end++;
        if(end-start==8&&!memcmp(names->data+start,"__OS_LOG",8)){found=1;break;}
        if(end==length)break;
        start=end+1;index++;
    }
    if(!found)return 1; /* No range attribute is read on this branch. */
    h->r->matches++;
    size_t cut_start=start,cut_end=end;
    if(end<length)cut_end++;else if(start)cut_start--;
    size_t new_length=length-(cut_end-cut_start);
    uint8_t *text=new_bytes(h,new_length+1);if(!text)return 0;
    if(cut_start)memcpy(text,names->data,cut_start);
    if(length>cut_end)memcpy(text+cut_start,names->data+cut_end,length-cut_end);
    text[new_length]=0;names->data=text;names->length=new_length+1;
    h->r->names_updated++; /* Assignment retires before range lookup/slicing. */
    size_t ri=prop_index(node,"segment-ranges");
    if(ri==SIZE_MAX)return oslog_fail(h,VM_OSLOG_RANGES_MISSING,node);
    Prop *ranges=node->props+ri;int is_string=string_value(ranges);
    if(!is_string){
        if(!ranges->length||ranges->length==4||ranges->length==8)
            return oslog_fail(h,VM_OSLOG_RANGES_TYPE,node); /* None/int slicing */
        if(ranges->length==16&&ranges->data[6]==0&&ranges->data[7]==0&&ranges->data[14]==0&&ranges->data[15]==0)
            return oslog_fail(h,VM_OSLOG_TYPED_RANGES_UNSUPPORTED,node);
    }
    if(index>(SIZE_MAX-32)/32)return oslog_fail(h,VM_OSLOG_TYPED_RANGES_UNSUPPORTED,node);
    size_t count=ranges->length-(is_string?1:0),lo=index*32,hi=lo+32;
    if(lo>count)lo=count;
    if(hi>count)hi=count;
    size_t size=count-(hi-lo);uint8_t *data=new_bytes(h,size+(is_string?1:0));if(!data)return 0;
    if(lo)memcpy(data,ranges->data,lo);
    if(count>hi)memcpy(data+lo,ranges->data+hi,count-hi);
    if(is_string)data[size]=0;
    ranges->data=data;ranges->length=size+(is_string?1:0);h->r->ranges_updated++;
    return 1;
}
int vm_sptm_adt_oslog_source_reference(const uint8_t *raw,size_t size,const vm_sptm_adt_layout *layout,
    vm_sptm_adt_oslog_snapshot snapshot,void *snapshot_context,
    vm_sptm_adt_write write,void *write_context,vm_sptm_adt_oslog_result *r)
{
    if(!r)return VM_OSLOG_WIRE_PENDING;
    memset(r,0,sizeof(*r));Oslog h={.p={.raw=raw,.size=size,.r=&r->wire},.r=r};
    Node *tree=NULL;uint8_t *wire=NULL;
    if(!raw&&size){r->wire.status=VM_ADT_INVALID_ARGUMENT;r->status=VM_OSLOG_WIRE_PENDING;goto done;}
    tree=parse_node(&h.p,0);
    if(!tree||!validate(&h.p,tree)){r->status=VM_OSLOG_WIRE_PENDING;goto done;}
    r->wire.parsed=1;r->wire.input_consumed=h.p.at;
    Node *arm=lookup(tree,"/arm-io");
    if(!arm)r->status=VM_OSLOG_ARM_IO_MISSING;
    else{
        int ok=1;
        /* Precisely children then their immediate nubs; not arm-io itself,
         * not grandchildren below those nubs, and only first token per node. */
        for(size_t i=0;ok&&i<arm->nc;i++){
            Node *node=arm->children[i];ok=transform_node(&h,node);
            for(size_t j=0;ok&&j<node->nc;j++)ok=transform_node(&h,node->children[j]);
        }
        if(ok)r->transformed=1;
    }
    if(r->status==VM_OSLOG_TYPED_RANGES_UNSUPPORTED)goto done;
    size_t total=0;
    if(!measure(&h.p,tree,&total)){r->status=VM_OSLOG_WIRE_PENDING;goto done;}
    wire=calloc(total?total:1,1);
    if(!wire){stop(&h.p,VM_ADT_ALLOCATION,0,0);r->status=VM_OSLOG_WIRE_PENDING;goto done;}
    size_t at=0;serialize(tree,wire,&at);r->wire.serialized_size=at;r->wire.built=1;
    if(snapshot&&snapshot(snapshot_context,wire,at))r->snapshot_retired=1;
    else if(!r->status)r->status=VM_OSLOG_SNAPSHOT_PENDING;
    if(!r->status&&layout){
        /* The next existing C producer consumes this producer's own raw
         * serialization. No original completed result is used. */
        vm_sptm_adt_result published;
        int status=vm_sptm_adt_oslog_wire_component(wire,at,NULL,0,layout,write,write_context,&published);
        if(status){r->wire=published;r->status=VM_OSLOG_PUBLICATION_PENDING;}
        else{r->wire=published;r->published=1;}
    }
done:free(wire);release(tree);free_buffers(h.buffers);return r->status;
}
int vm_sptm_adt_oslog_transform(const uint8_t *raw,size_t size,vm_sptm_adt_oslog_snapshot snapshot,
                              void *context,vm_sptm_adt_oslog_result *r)
{return vm_sptm_adt_oslog_source_reference(raw,size,NULL,snapshot,context,NULL,NULL,r);}
