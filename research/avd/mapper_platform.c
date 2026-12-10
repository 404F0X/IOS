#include <stdint.h>
#include <string.h>

typedef int (*read_fn)(void *,uint64_t,uint64_t,unsigned,void *);
typedef int (*sys_fn)(void *,uint64_t,uint32_t,uint64_t *);
typedef struct {void *ctx;read_fn read;sys_fn sys;} environment;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define R(pc,a,n,p) do{if(!e->read(e->ctx,K(pc),(a),(n),(p)))return 0;}while(0)

/* The char-key getter first interns the key, before reading the receiver.
 * Locals replace its stack temporaries. Target vector loads retain their
 * exact addresses/order, including bytes adjacent to the property string.
 * This bounded prefix ends at findSymbol's first thread-context operation.
 */
int mapper_platform_query_prefix(environment *e,uint64_t object,uint64_t key,
                                 uint64_t *stop_pc,uint64_t *key_length)
{
    (void)object;
    uint8_t value[16],positions[16],mask[16];
    uint64_t cursor=key&~UINT64_C(15),limit=UINT64_C(0x3fffe)+(key&15),length=0;
    R(7fc683c,cursor,16,value);
    R(7fc6844,K(7fc6800),16,positions);
    R(7fc6850,K(7fc6810)-(key&15),16,mask);
    for(unsigned n=0;n<16;n++)value[n]|=mask[n];
    for(;;){
        unsigned minimum=255;
        for(unsigned n=0;n<16;n++)if(value[n]<minimum)minimum=value[n];
        if(!minimum){
            minimum=255;
            for(unsigned n=0;n<16;n++){
                unsigned lane=(value[n]?255:0)|positions[n];
                if(lane<minimum)minimum=lane;
            }
            length=cursor-key+minimum;break;
        }
        uint64_t before=limit;limit-=16;
        if(before<=16){length=cursor-key+limit+16;break;}
        cursor+=16;R(7fc6860,cursor,16,value);
    }
    *key_length=length;
    if(length>UINT64_C(0x3fffd)){*stop_pc=K(85c1954);return 2;}
    uint64_t guard;R(85c0858,K(ab4d000),8,&guard);
    if(length>=0x81){*stop_pc=K(85c0930);return 2;}
    /* memcpy's small, non-overlap path copies eight-byte beats then bytes. */
    uint64_t source=key,remaining=length;
    while(remaining>=8){uint64_t beat;R(7fc0af8,source,8,&beat);source+=8;remaining-=8;}
    while(remaining){uint8_t beat;R(7fc0b10,source,1,&beat);source++;remaining--;}
    *stop_pc=K(85c08ec);
    uint64_t thread;
    if(!e->sys(e->ctx,*stop_pc,0xd538d088,&thread))return 0;
    /* A bound TPIDR starts the SMR/preemption protocol, not a lookup result. */
    *stop_pc=K(85c08f0);return 2;
}
