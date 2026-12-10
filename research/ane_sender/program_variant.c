/* Readable T8132 prefix of initializeANESoCConfig (21G101).
 * Entry is the explicit post-bootarg selector ABI documented in program_surface.md.
 * Immutable configuration literals are read from the caller's target image.
 * The caller retains ownership of the driver and the pending allocation.
 */
#include <stdint.h>

typedef int (*ane_config_read)(void *, uint64_t, void *, unsigned);
typedef int (*ane_config_write)(void *, uint64_t, const void *, unsigned);
struct ane_config_bus { void *context; ane_config_read read; ane_config_write write; };
struct ane_config_allocation { uint64_t type_view; uint64_t bytes; };
enum { ANE_CONFIG_IO_STOP=-1, ANE_CONFIG_UNSUPPORTED_TYPE=-2,
       ANE_CONFIG_NEEDS_ALLOCATION=1 };

static int put(struct ane_config_bus *bus, uint64_t address, uint64_t value, unsigned width)
{
    unsigned char data[8];
    for (unsigned i=0; i<width; ++i) data[i]=(unsigned char)(value>>(8*i));
    return bus->write(bus->context,address,data,width);
}

static int literal(struct ane_config_bus *bus, uint64_t destination,
                   uint64_t source, unsigned width)
{
    unsigned char data[16];
    return bus->read(bus->context,source,data,width) &&
           bus->write(bus->context,destination,data,width);
}

int ane_t8132_config_prefix(struct ane_config_bus *bus, uint64_t driver,
                           struct ane_config_allocation *request)
{
    const uint64_t kernel=UINT64_C(0xfffffe0000000000);
    unsigned char data[4];
    if (!bus->read(bus->context,driver+0x15c,data,4)) return ANE_CONFIG_IO_STOP;
    uint32_t type=(uint32_t)data[0]|((uint32_t)data[1]<<8)|
                  ((uint32_t)data[2]<<16)|((uint32_t)data[3]<<24);
    if (type!=0x100) return ANE_CONFIG_UNSUPPORTED_TYPE;
    if (!put(bus,driver+0xe118,0xc0,4) ||
        !put(bus,driver+0x158,7,4) ||
        !put(bus,driver+0x3a28,UINT64_C(0x380700000),8) ||
        !put(bus,driver+0x348,0x700000,4) ||
        !put(bus,driver+0x3a48,UINT64_C(0x381200000),8) ||
        !literal(bus,driver+0x3a58,kernel+0x73265c0,8) ||
        !literal(bus,driver+0x3ac0,kernel+0x73267d0,16) ||
        !put(bus,driver+0x3600,kernel+0xacb7358,8) ||
        !put(bus,driver+0x3608,kernel+0xacb90d0,8) ||
        !literal(bus,driver+0x3610,kernel+0x73265c8,8) ||
        !put(bus,driver+0x35bc,6,4)) return ANE_CONFIG_IO_STOP;
    request->type_view=kernel+0x7c2efc0;
    request->bytes=0x60;
    return ANE_CONFIG_NEEDS_ALLOCATION;
}
