/* Readable model of CAvdApCommCatnip's new zero-allocation lifecycle,
 * generic ABORT command initialization and enqueue copy. */
#include <stdint.h>
#include <string.h>
static void p32(uint8_t *p, uint32_t x) { memcpy(p,&x,4); }
static void p64(uint8_t *p, uint64_t x) { memcpy(p,&x,8); }

void command_packet_model(uint8_t object[0x8e0], uint8_t packet[96],
    uint64_t owner, uint64_t provider, uint64_t derived_vptr, uint32_t tag)
{
    /* Explicit fresh zero allocation-return contract from Z_ZERO wrapper. */
    memset(object,0,0x8e0);
    /* 895e844 base constructor, then 89d90fc derived vptr store. */
    p64(object,derived_vptr);
    p64(object+0x5a0,owner);p64(object+0x5a8,provider);
    object[0x5cc]=1;
    for (unsigned i=0;i<8;i++) p32(object+0x57c+4*i,UINT32_MAX);
    /* 895f164 ABORT stack producer initializes exactly80 bytes. */
    uint8_t prefix[80]={0};
    p32(prefix,((tag&0xffff)<<16)|2);
    /* 89daac0 getter selects96-byte slots; 895ee80 copies80 bytes. */
    memcpy(object+0x5d0,prefix,sizeof(prefix));
    p32(object+0x114,1);
    memcpy(packet,object+0x5d0,96);
}

int packet_access_model(uint64_t packet, uint64_t offset,
    uint64_t source_after_read, uint32_t remaining,
    uint64_t provider, const uint64_t actual_args[3], uint32_t first_word)
{
    return source_after_read==packet+4 && remaining==24 &&
        actual_args[0]==provider && actual_args[1]==offset &&
        actual_args[2]==first_word;
}
