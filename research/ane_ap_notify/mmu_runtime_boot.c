/* Independent banked-SP state and processor classification.
 * Processor identification is target95344; inputs are function ABI values,
 * never inferred device MIDR/MPIDR. The main runtime remains at native MRS.
 */
#include <stdint.h>

typedef struct {
    uint64_t bank[2];
    unsigned known;
    unsigned selected;
} banked_stack;

/* Select changes the bank; an unknown bank stays unknown until a pure write. */
static void select_stack(banked_stack *s, unsigned selected) { s->selected=selected; }
static void write_stack(banked_stack *s, uint64_t value) {
    s->bank[s->selected]=value;
    s->known|=1U<<s->selected;
}

void rtkit_runtime_stacks(uint64_t entry_sp, uint64_t exception_base,
                          uint64_t exception_size, uint64_t output[5]) {
    banked_stack s={{entry_sp,0},1,0};
    write_stack(&s,entry_sp-UINT64_C(0xa0));
    select_stack(&s,1);
    output[4]=(s.known>>s.selected)&1U; /* unknown before pure overwrite */
    write_stack(&s,exception_base+exception_size);
    select_stack(&s,0);
    output[0]=s.bank[0];output[1]=s.bank[1];
    output[2]=s.selected;output[3]=s.known;
}

/* output[0]=microarchitecture selector; output[1]=family selector.
 * A diagnostic request returns1 after the target's unconditional output clear.
 */
int rtkit_processor_info(uint64_t midr, uint64_t mpidr, uint32_t output[2]) {
    unsigned cluster=(unsigned)(mpidr>>16)&255U;
    unsigned part=(unsigned)midr&0xfff0U;
    output[0]=output[1]=0;
    if ((midr&UINT64_C(0xff0f0000))!=UINT64_C(0x610f0000) || cluster>3) return 1;
    switch(cluster) {
    case 0:
        output[1]=21;output[0]=(unsigned)(midr>>8)&31U;
        if (part==0x150 || part==0xd0) { output[1]=24;output[0]+=2; }
        else if (midr&(UINT64_C(1)<<13)) { output[1]=24;output[0]=(unsigned)(midr>>8)&15U; }
        break;
    case 1: output[1]=22;output[0]=(unsigned)(midr>>8)&31U;break;
    case 2:
        output[1]=23;
        output[0]=(part==0x140 || part==0xe0)?((unsigned)(midr>>8)&31U)+2:((unsigned)(midr>>8)&15U);
        break;
    case 3: output[1]=24;output[0]=(unsigned)(midr>>8)&15U;break;
    }
    return 0;
}

/* Walk the reset-produced 40-bit VA / 16KiB three-level tables.
 * The complete input buffer is the saved parent's physical table storage;
 * neither its descriptors nor its expected PA are supplied by Python.
 */
int rtkit_runtime_walk(uint64_t address, uint64_t root, uint64_t table_base,
                       const unsigned char *table, uint64_t table_bytes,
                       unsigned write, uint64_t *physical) {
    const unsigned shifts[3]={36,25,14};
    uint64_t base=root, count=16, descriptor=0;
    if (address>=(UINT64_C(1)<<40) || table_bytes<8) return 1;
    for (unsigned level=0;level<3;level++) {
        uint64_t entry=base+((address>>shifts[level])&(count-1))*8;
        if (entry<table_base || entry-table_base>table_bytes-8) return 2;
        descriptor=0;
        for (unsigned j=0;j<8;j++)
            descriptor|=(uint64_t)table[entry-table_base+j]<<(j*8);
        if ((descriptor&3)!=3) return 3;
        base=descriptor&(((UINT64_C(1)<<42)-1)&~UINT64_C(0x3fff));
        count=2048;
    }
    if (write && (descriptor&0x80)) return 4;
    *physical=base|(address&0x3fff);
    return 0;
}
