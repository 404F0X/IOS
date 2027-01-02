/* Independent semantic model of the target's three-level legacy decoder. */
#include <stdint.h>
#include <string.h>

static void put(uint8_t *p,uint32_t v) {
    for(unsigned i=0;i<4;i++)p[i]=(uint8_t)(v>>(i*8));
}
static uint32_t get(const uint8_t *p) {
    return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
}
void rtkit_cache_saved_call(uint8_t *stack,uint64_t fp) {
    /* Both clear calls enter935b4. The later a5754 tail wrapper preserves
     * the actual94b0c caller return94b10 in the shared16-byte stack slot. */
    for(unsigned j=0;j<8;j++) {
        stack[j]=(uint8_t)(fp>>(8*j));
        stack[8+j]=(uint8_t)(UINT64_C(0x94b10)>>(8*j));
    }
}
static unsigned describe(uint8_t *table,unsigned offset,unsigned bank,
                          const uint64_t *ccsidr,unsigned present) {
    if(!(present&(1u<<bank)))return bank+1;
    uint32_t raw=(uint32_t)ccsidr[bank];
    put(table+offset+4,((raw>>13)&0x7fff)+1);
    put(table+offset+8,((raw>>3)&0x3ff)+1);
    put(table+offset+12,16u<<(raw&7));
    return 0;
}
unsigned rtkit_cache_geometry(uint8_t *table,uint32_t clidr,
                               const uint64_t *ccsidr,unsigned present) {
    put(table+8,(clidr>>24)&7);put(table+12,(clidr>>27)&7);
    put(table+20,clidr==0?8:0);
    memset(table+28,0,48);memset(table+76,0,16);
    for(unsigned level=0;level<3;level++) {
        unsigned kind=(clidr>>(3*level))&7,need;
        if(kind==2 || kind==3 || kind==4) {
            need=describe(table,28+16*level,2*level,ccsidr,present);
            if(need)return need;
        }
        if((kind==1 || kind==3) && level==0) {
            need=describe(table,76,1,ccsidr,present);
            if(need)return need;
        }
        if(kind==2 || kind==3 || kind==4) {
            uint32_t line=get(table+28+16*level+12);
            if(line>get(table+20))put(table+20,line);
        }
    }
    return 0;
}
