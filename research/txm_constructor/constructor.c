/* TXM fa924a54-3f38-3e38-9ffc-b8eb6fcc9f34.
 * Semantic reconstruction of 1b214..1b4d0 and 21380..2157c.
 * DT/string/log/restore/formatter/DER callees are explicit services, not stubs. */
#include "constructor.h"
#define B UINT64_C(0xfffffff017000000)
#define PC(x) (B + (x))
#define STATE PC(0x10428)

static txm_constructor_result done(void) { return (txm_constructor_result){1, 0}; }
static txm_constructor_result stopped(uint64_t pc) { return (txm_constructor_result){0, pc}; }
#define REQUIRE(expression, pc) do { if (!(expression)) return stopped(PC(pc)); } while (0)

static int read_value(const txm_constructor_services *s, uint64_t pc,
                      uint64_t address, unsigned width, uint64_t *out)
{
    uint8_t bytes[8];
    if (!s->read(s->opaque, pc, address, bytes, width)) return 0;
    *out = 0;
    for (unsigned i = 0; i < width; ++i) *out |= (uint64_t)bytes[i] << (8 * i);
    return 1;
}

static int write_value(const txm_constructor_services *s, uint64_t pc,
                       uint64_t address, unsigned width, uint64_t value)
{
    uint8_t bytes[8];
    for (unsigned i = 0; i < width; ++i) bytes[i] = (uint8_t)(value >> (8 * i));
    return s->write(s->opaque, pc, address, bytes, width);
}

static int call(const txm_constructor_services *s, uint64_t caller,
                uint64_t entry, uint64_t sp, uint64_t *result,
                uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e)
{
    const uint64_t args[8] = {a, b, c, d, e, 0, 0, 0};
    return s->call(s->opaque, caller, entry, sp, args, result);
}

static uint64_t log_value(const txm_constructor_services *s, uint64_t store_pc,
                     uint64_t caller, uint64_t sp, uint64_t format,
                     int has_argument, uint64_t argument)
{
    uint64_t ignored;
    if (has_argument && !write_value(s, store_pc, sp, 8, argument)) return store_pc;
    if (!call(s, caller, PC(0x1ccf8), sp, &ignored, format, 0, 0, 0, 0)) return caller;
    return 0;
}
#define LOG(store, caller, format, has, value) do { \
    uint64_t failed = log_value(s, PC(store), PC(caller), sp, PC(format), has, value); \
    if (failed) return stopped(failed); \
} while (0)

txm_constructor_result txm_udid_query(const txm_constructor_services *s,
                                     uint64_t destination, uint64_t entry_sp)
{
    uint64_t sp = entry_sp - 0x70, value, length, data, chosen, product, chip;
    uint64_t context = STATE + 0x30, format = 0, log_pc = 0;
    int has_argument = 0;
    REQUIRE(read_value(s, PC(0x213a0), STATE + 0x40, 1, &value), 0x213a0);
    if (!value) {
        REQUIRE(call(s, PC(0x21578), PC(0x20bdc), sp, &value, 0x11, 0, 0, 0, 0), 0x21578);
        return stopped(PC(0x21578));
    }
    REQUIRE(write_value(s, PC(0x213ac), sp + 0x38, 8, 0), 0x213ac);
    REQUIRE(write_value(s, PC(0x213b0), sp + 0x28, 8, 0), 0x213b0);
    REQUIRE(write_value(s, PC(0x213b0), sp + 0x30, 8, 0), 0x213b0);
    REQUIRE(write_value(s, PC(0x213b4), sp + 0x18, 8, 0), 0x213b4);
    REQUIRE(write_value(s, PC(0x213b4), sp + 0x20, 8, 0), 0x213b4);
    REQUIRE(write_value(s, PC(0x213b8), sp + 0x14, 4, 0), 0x213b8);
    REQUIRE(call(s, PC(0x213d4), PC(0x41834), sp, &value,
                 context, 0, PC(0x8894), sp + 0x38, 0), 0x213d4);
    if ((uint32_t)value != 1) {
        REQUIRE(call(s, PC(0x21578), PC(0x20bdc), sp, &value, 0x29, 0, 0, 0, 0), 0x21578);
        return stopped(PC(0x21578));
    }
    REQUIRE(call(s, PC(0x213f4), PC(0x41834), sp, &value,
                 context, 0, PC(0x8abd), sp + 0x30, 0), 0x213f4);
    if ((uint32_t)value != 1) {
        REQUIRE(call(s, PC(0x21578), PC(0x20bdc), sp, &value, 0x2a, 0, 0, 0, 0), 0x21578);
        return stopped(PC(0x21578));
    }
    REQUIRE(read_value(s, PC(0x21400), sp + 0x30, 8, &product), 0x21400);
    REQUIRE(call(s, PC(0x21418), PC(0x41a4c), sp, &value,
                 context, product, PC(0x8ac6), sp + 0x18, sp + 0x14), 0x21418);
    if ((uint32_t)value != 1) { format = PC(0x8ad3); goto logged; }
    REQUIRE(read_value(s, PC(0x21424), sp + 0x14, 4, &length), 0x21424);
    if (length != 4) {
        value = length; has_argument = 1; format = PC(0x8b04); log_pc = PC(0x2148c); goto logged;
    }
    REQUIRE(read_value(s, PC(0x21430), sp + 0x18, 8, &data), 0x21430);
    REQUIRE(read_value(s, PC(0x21434), data, 4, &value), 0x21434);
    if (value != 2) { has_argument = 1; format = PC(0x8b31); log_pc = PC(0x2149c); goto logged; }
    REQUIRE(read_value(s, PC(0x21440), sp + 0x38, 8, &chosen), 0x21440);
    REQUIRE(call(s, PC(0x21458), PC(0x41a4c), sp, &value,
                 context, chosen, PC(0x8b4e), sp + 0x20, sp + 0x14), 0x21458);
    if ((uint32_t)value != 1) { format = PC(0x8b56); goto logged; }
    REQUIRE(read_value(s, PC(0x21464), sp + 0x14, 4, &length), 0x21464);
    if (length <= 3) { value = length; has_argument = 1; format = PC(0x8b81); log_pc = PC(0x21470); goto logged; }
    REQUIRE(read_value(s, PC(0x214cc), sp + 0x38, 8, &chosen), 0x214cc);
    REQUIRE(call(s, PC(0x214e4), PC(0x41a4c), sp, &value,
                 context, chosen, PC(0x8ba9), sp + 0x28, sp + 0x14), 0x214e4);
    if ((uint32_t)value != 1) { format = PC(0x8bb8); goto logged; }
    REQUIRE(read_value(s, PC(0x214f0), sp + 0x14, 4, &length), 0x214f0);
    if (length <= 7) { value = length; has_argument = 1; format = PC(0x8bea); log_pc = PC(0x214fc); goto logged; }
    /* Actual LDP loads both pointers before either pointed-to read. */
    uint8_t pair[16];
    REQUIRE(s->read(s->opaque, PC(0x21518), sp + 0x20, pair, 16), 0x21518);
    data = value = 0;
    for (unsigned i = 0; i < 8; ++i) {
        data |= (uint64_t)pair[i] << (8 * i);
        value |= (uint64_t)pair[i + 8] << (8 * i);
    }
    REQUIRE(read_value(s, PC(0x2151c), value, 8, &value), 0x2151c);
    REQUIRE(read_value(s, PC(0x21520), data, 4, &chip), 0x21520);
    REQUIRE(write_value(s, PC(0x21524), sp, 8, chip), 0x21524);
    REQUIRE(write_value(s, PC(0x21524), sp + 8, 8, value), 0x21524);
    REQUIRE(call(s, PC(0x21530), PC(0x2157c), sp, &value,
                 destination, UINT64_MAX, 0, 0, 0), 0x21530);
    /* CMN W0,#1 then signed CMP W0,#31. */
    if ((uint32_t)value == UINT32_MAX || (int32_t)value > 31) {
        has_argument = 1; format = PC(0x8c59); log_pc = PC(0x21550);
    } else format = PC(0x8c26);
logged:
    {
        uint64_t failed = log_value(s, log_pc, PC(0x214b4), sp, format, has_argument, value);
        if (failed) return stopped(failed);
    }
    return done();
}

static uint64_t signed_store(const txm_constructor_services *s, uint64_t pc,
                        uint64_t function, uint64_t modifier, uint64_t offset)
{
    uint64_t value;
    if (!s->pacia(s->opaque, pc, function, modifier, &value)) return pc;
    if (!write_value(s, pc + 4, STATE + offset, 8, value)) return pc + 4;
    return 0;
}

#define SIGNED(site, function, modifier, offset) do { \
    uint64_t failed = signed_store(s, PC(site), PC(function), modifier, offset); \
    if (failed) return stopped(failed); \
} while (0)

txm_constructor_result txm_constructor_initialize(const txm_constructor_services *s,
                                                  uint64_t entry_sp)
{
    uint64_t sp = entry_sp - 0x30, value, device, policy, flag, restore;
    uint8_t first[16], second[16];
    static const uint32_t tables[7] = {0x10ad8, 0x10a98, 0x10ad8, 0x10b58,
                                       0x10b98, 0x10b18, 0xcdb0};
    REQUIRE(write_value(s, PC(0x1b230), STATE + 0x260, 1, 0), 0x1b230);
    REQUIRE(call(s, PC(0x1b234), PC(0x210a4), sp, &value, 0, 0, 0, 0, 0), 0x1b234);
    REQUIRE(write_value(s, PC(0x1b238), STATE + 0x90, 1, value), 0x1b238);
    REQUIRE(call(s, PC(0x1b23c), PC(0x20e64), sp, &value, 0, 0, 0, 0, 0), 0x1b23c);
    REQUIRE(write_value(s, PC(0x1b240), STATE + 5, 1, value), 0x1b240);
    LOG(0x1b248, 0x1b254, 0x82f5, 1, (uint32_t)value);
    REQUIRE(read_value(s, PC(0x1b258), STATE + 5, 1, &device), 0x1b258);
    if (device > 6) {
        REQUIRE(write_value(s, PC(0x1b4c0), sp, 8, device), 0x1b4c0);
        REQUIRE(call(s, PC(0x1b4cc), PC(0x209b4), sp, &value, PC(0x8317), 0, 0, 0, 0), 0x1b4cc);
        return stopped(PC(0x1b4cc));
    }
    if (!device) REQUIRE(write_value(s, PC(0x1b28c), STATE + 0x260, 1, 1), 0x1b28c);
    policy = PC(tables[device]);
    for (unsigned offset = 0; offset < 64; offset += 32) {
        uint64_t load_pc = offset ? PC(0x1b30c) : PC(0x1b304);
        uint64_t store_pc = offset ? PC(0x1b310) : PC(0x1b308);
        REQUIRE(s->read(s->opaque, load_pc, policy + offset, first, 16), offset ? 0x1b30c : 0x1b304);
        REQUIRE(s->read(s->opaque, load_pc, policy + offset + 16, second, 16), offset ? 0x1b30c : 0x1b304);
        REQUIRE(s->write(s->opaque, store_pc, STATE + 0x128 + offset, first, 16), offset ? 0x1b310 : 0x1b308);
        REQUIRE(s->write(s->opaque, store_pc, STATE + 0x138 + offset, second, 16), offset ? 0x1b310 : 0x1b308);
    }
    REQUIRE(write_value(s, PC(0x1b318), STATE + 0x168, 8, STATE + 0x128), 0x1b318);
    REQUIRE(write_value(s, PC(0x1b320), STATE + 0x178, 8, STATE + 0x48), 0x1b320);
    REQUIRE(call(s, PC(0x1b324), PC(0x20fcc), sp, &flag, 0, 0, 0, 0, 0), 0x1b324);
    REQUIRE(call(s, PC(0x1b334), PC(0x18470), sp, &restore, PC(0x833c), 0, 0, 0, 0), 0x1b334);
    if (!(restore & 0xffff) || (flag & 1)) {
        value = 1;
        REQUIRE(write_value(s, PC(0x1b350), STATE + 0x12c, 1, value), 0x1b350);
    } else REQUIRE(read_value(s, PC(0x1b344), STATE + 0x12c, 1, &value), 0x1b344);
    REQUIRE(write_value(s, PC(0x1b354), STATE + 3, 1, value), 0x1b354);
    LOG(0x1b35c, 0x1b368, 0x8345, 1, (uint32_t)value);
    SIGNED(0x1b378, 0x1b1c8, 0xa51f, 0x170);
    SIGNED(0x1b38c, 0x1cb00, 0x7e51, 0x180);
    REQUIRE(write_value(s, PC(0x1b398), STATE + 0x188, 1, 1), 0x1b398);
    for (unsigned i = 0; i < 2; ++i) {
        const uint8_t zero[16] = {0};
        REQUIRE(s->write(s->opaque, PC(0x1b3a0), STATE + 0x190 + 16 * i, zero, 16), 0x1b3a0);
    }
    txm_constructor_result udid = txm_udid_query(s, STATE + 0x190, sp);
    if (!udid.completed) return udid;
    REQUIRE(read_value(s, PC(0x1b3ac), STATE + 0x168, 8, &policy), 0x1b3ac);
    REQUIRE(read_value(s, PC(0x1b3b0), policy + 0x31, 1, &value), 0x1b3b0);
    if (value) {
        uint64_t owner;
        REQUIRE(read_value(s, PC(0x1b3b8), STATE + 0x178, 8, &owner), 0x1b3b8);
        REQUIRE(call(s, PC(0x1b3d0), PC(0x260ac), sp, &value,
                     owner, STATE + 0x1f8, PC(0xc6c4), 0x12b, 0), 0x1b3d0);
        if ((value >> 8) & 0xff) {
            value = (uint32_t)value;
            REQUIRE(call(s, PC(0x1b4bc), PC(0x20bdc), sp, &restore, 0xf1, value, 0, 0, 0), 0x1b4bc);
            return stopped(PC(0x1b4bc));
        }
        SIGNED(0x1b3e8, 0x1b12c, 0x4151, 0x1b0);
        SIGNED(0x1b3fc, 0x1c7c8, 0x307a, 0x1b8);
        REQUIRE(write_value(s, PC(0x1b400), STATE + 0x1c0, 8, STATE + 0x1f8), 0x1b400);
        REQUIRE(read_value(s, PC(0x1b404), STATE + 0x168, 8, &policy), 0x1b404);
    }
    REQUIRE(read_value(s, PC(0x1b408), policy + 0x32, 1, &value), 0x1b408);
    if (value) SIGNED(0x1b41c, 0x1c950, 0x307a, 0x1c8);
    REQUIRE(read_value(s, PC(0x1b424), policy + 0x30, 1, &value), 0x1b424);
    if (value) {
        SIGNED(0x1b438, 0x1cbac, 0x423, 0x1d0);
        SIGNED(0x1b44c, 0x1cbfc, 0x73d8, 0x1d8);
    }
    REQUIRE(read_value(s, PC(0x1b454), policy + 0x33, 1, &value), 0x1b454);
    if (value) SIGNED(0x1b468, 0x1cc48, 0xa51f, 0x1e0);
    SIGNED(0x1b47c, 0x1ca44, 0x2303, 0x1e8);
    REQUIRE(write_value(s, PC(0x1b484), STATE + 0x1f0, 2, 0), 0x1b484);
    REQUIRE(write_value(s, PC(0x1b488), STATE + 0x1f2, 1, 0), 0x1b488);
    REQUIRE(write_value(s, PC(0x1b48c), STATE + 0x1f4, 1, 0), 0x1b48c);
    REQUIRE(call(s, PC(0x1b490), PC(0x2117c), sp, &value, 0, 0, 0, 0, 0), 0x1b490);
    REQUIRE(write_value(s, PC(0x1b494), STATE + 0x1f3, 1, value), 0x1b494);
    REQUIRE(write_value(s, PC(0x1b498), STATE + 0x25c, 2, 0), 0x1b498);
    REQUIRE(write_value(s, PC(0x1b49c), STATE + 0x25e, 1, 0), 0x1b49c);
    return done();
}
