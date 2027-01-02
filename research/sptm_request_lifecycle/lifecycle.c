/* Readable transition/context semantics; original binary supplies the rows. */
#include <stdint.h>
#include <string.h>

static uint64_t load64(const unsigned char *p) {
    uint64_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static void store64(unsigned char *p, uint64_t value) {
    memcpy(p, &value, sizeof(value));
}

/* 6088c..6091c. special = {SPSR_GL1, SP_EL0, ELR_GL1}. */
void request_save(const uint64_t regs[31], const unsigned char simd[512],
                  const uint64_t special[3], unsigned char cpu[0x600]) {
    uint64_t nesting=load64(cpu+0x440);
    unsigned char *saved=cpu+(nesting==1 ? 0x540 : 0x488);
    memcpy(cpu+0x448, regs, 8*sizeof(uint64_t));
    memcpy(saved, regs+19, 10*sizeof(uint64_t));
    memcpy(saved+0x90, regs+29, 2*sizeof(uint64_t));
    for (unsigned i=0; i<8; ++i) memcpy(saved+0x50+i*8, simd+(8+i)*16, 8);
    store64(cpu+0x440,nesting+1);
    store64(saved+0xb0,special[0]);
    store64(saved+0xa0,special[1]);
    store64(saved+0xa8,special[2]);
}

/* 8e918 selected row: this case uses flags1 admission / flags0 completion. */
uint64_t request_transition(unsigned char cpu[0x600], const unsigned char *table,
                           unsigned event) {
    const unsigned char *row=table+cpu[0x438]*0x180+event*32;
    cpu[0x410]=row[0x10];
    cpu[0x438]=row[0];
    uint64_t pointer=load64(row+8);
    return ((pointer & UINT64_C(0x0000ffffffffffff)) | UINT64_C(0xffff000000000000))
           - UINT64_C(0xfffffff027000000);
}

/* 60334 saves callback results; 602ac clears dispatch kind; 60b64 restores. */
void request_finish(unsigned char cpu[0x600], const uint64_t results[8],
                    uint64_t regs[31], unsigned char simd[512]) {
    memcpy(cpu+0x448,results,8*sizeof(uint64_t));
    store64(cpu+0x418,0);
    uint64_t nesting=load64(cpu+0x440)-1;
    store64(cpu+0x440,nesting);
    const unsigned char *saved=cpu+(nesting==1 ? 0x540 : 0x488);
    memcpy(regs+19,saved,10*sizeof(uint64_t));
    memcpy(regs+29,saved+0x90,2*sizeof(uint64_t));
    for (unsigned i=0; i<8; ++i) {
        memcpy(simd+(8+i)*16, saved+0x50+i*8, 8);
        memset(simd+(8+i)*16+8, 0, 8);
    }
}
