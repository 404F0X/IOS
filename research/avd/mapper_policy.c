/* The real IOPlatformExpert property-result CMP/CSET/BL feeds the policy.
 * This bounded readable path preserves the first absent lock/thread input.
 * No bool chooses the native platform policy.
 */
#include <stdint.h>
#define B UINT64_C(0xfffffe0000000000)
typedef int (*rd)(void *,uint64_t,uint64_t,unsigned,uint64_t *);
typedef int (*wr)(void *,uint64_t,uint64_t,unsigned,uint64_t);
typedef struct {void *ctx;rd read;wr write;} policy_bus;
int mapper_policy_property_return(policy_bus *b,uint64_t property_result,uint64_t *stop_pc) {
    uint64_t lock;
    if(property_result) {
        if(!b->write(b->ctx,B+0x865896c,B+0xab3f2c0,8,2))return 0;
        *stop_pc=B+0x866e92c;return 1;
    }
    if(!b->read(b->ctx,B+0x8658984,B+0xabf7e80,8,&lock))return 0;
    *stop_pc=B+0x8658988;
    return -3; /* real MRS TPIDR_EL1 -> thread id/CASA lock protocol follows */
}
int mapper_policy_resume_dma_gate(policy_bus *b,uint64_t object,uint64_t retained_flags,uint64_t *stop_pc) {
    uint64_t system,entries;
    if(!b->read(b->ctx,B+0x8663254,B+0xab3f2c0,8,&system))return 0;
    if(!system){*stop_pc=B+0x8663634;return -3;}
    if(retained_flags&(1u<<12)){*stop_pc=B+0x8663610;return -3;}
    if(!b->read(b->ctx,B+0x8663260,object+0x90,8,&entries))return 0;
    *stop_pc=entries?B+0x8663268:B+0x8663568;
    return -3; /* next dataP read or real initMemoryEntries call block */
}
