/* Target TXM fa924a54..., guest layout at fffffff017010428.
 * All addresses and signed function-pointer bit patterns are guest u64s.
 * Padding is opaque. Field names reflect observed use, not recovered symbols.
 */
#ifndef RECONSTRUCTED_TXM_CONSTRUCTOR_STATE_H
#define RECONSTRUCTED_TXM_CONSTRUCTOR_STATE_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t base;
    uint64_t size;
} txm_dt_context;

typedef struct {
    uint32_t properties;
    uint32_t children;
} txm_dt_node_header;

typedef struct {
    char name[32];
    uint32_t value_size;
    /* value follows, next record is aligned to four bytes */
} txm_dt_property_header;

/* Observed prefix of the upstream handoff object, not its complete type. */
typedef struct {
    uint8_t opaque_000[0x10];
    uint64_t device_tree_base;              /* +010 -> state+030 */
    uint64_t device_tree_size;              /* +018 -> state+038 */
    uint8_t opaque_020[0x38];
    uint64_t bootargs_address;              /* +058 -> state+248 */
} txm_boot_handoff_prefix;

typedef struct {
    uint8_t opaque_000[3];
    uint8_t platform_code_only;             /* +003 */
    uint8_t opaque_004;
    uint8_t device_type;                    /* +005 */
    uint8_t opaque_006[0x12];
    uint64_t log_base;                      /* +018, read by 1cd48 */
    uint64_t log_size;                      /* +020, read by 1cd50 */
    uint8_t opaque_028[8];
    txm_dt_context device_tree;             /* +030, helpers' X0 */
    uint8_t device_tree_ready;              /* +040 */
    uint8_t opaque_041[7];
    uint8_t owner_opaque_048[0x48];          /* +048, context owner */
    uint8_t research_enabled;               /* +090 */
    uint8_t opaque_091[0x97];
    uint8_t device_policy[64];              /* +128, copied target table */
    uint64_t policy_address;               /* +168 -> +128 */
    uint64_t signed_fn_1b1c8;               /* +170, IA modifier a51f */
    uint64_t owner_address;                /* +178 -> +048 */
    uint64_t signed_fn_1cb00;               /* +180, IA modifier 7e51 */
    uint8_t initialized_188;                /* +188 */
    uint8_t opaque_189[7];
    uint8_t udid_text[32];                  /* +190 */
    uint64_t signed_fn_1b12c;               /* +1b0, IA modifier 4151 */
    uint64_t signed_fn_1c7c8;               /* +1b8, IA modifier 307a */
    uint64_t context_address;              /* +1c0 -> +1f8 */
    uint64_t signed_fn_1c950;               /* +1c8, IA modifier 307a */
    uint64_t signed_fn_1cbac;               /* +1d0, IA modifier 0423 */
    uint64_t signed_fn_1cbfc;               /* +1d8, IA modifier 73d8 */
    uint64_t signed_fn_1cc48;               /* +1e0, IA modifier a51f */
    uint64_t signed_fn_1ca44;               /* +1e8, IA modifier 2303 */
    uint16_t state_1f0;
    uint8_t state_1f2;
    uint8_t debug_enabled;                  /* +1f3 */
    uint8_t state_1f4;
    uint8_t opaque_1f5[3];
    uint8_t der_context[64];                /* +1f8, output of 260ac */
    uint8_t opaque_238[0x10];
    uint64_t bootargs_address;             /* +248, loaded by 184a0 */
    uint8_t opaque_250[0xc];
    uint16_t state_25c;
    uint8_t state_25e;
    uint8_t opaque_25f;
    uint8_t mac_policy_flag;                /* +260, set for device type 0 */
} txm_constructor_state;

_Static_assert(sizeof(txm_dt_context) == 16, "DT context");
_Static_assert(sizeof(txm_dt_node_header) == 8, "DT node header");
_Static_assert(sizeof(txm_dt_property_header) == 36, "DT property header");
_Static_assert(offsetof(txm_boot_handoff_prefix, device_tree_base) == 0x10, "boot DT base");
_Static_assert(offsetof(txm_boot_handoff_prefix, device_tree_size) == 0x18, "boot DT size");
_Static_assert(offsetof(txm_boot_handoff_prefix, bootargs_address) == 0x58, "bootargs input");
#define TXM_OFFSET(field, expected) \
    _Static_assert(offsetof(txm_constructor_state, field) == expected, #field)
TXM_OFFSET(platform_code_only, 0x003);
TXM_OFFSET(device_type, 0x005);
TXM_OFFSET(log_base, 0x018);
TXM_OFFSET(log_size, 0x020);
TXM_OFFSET(device_tree, 0x030);
TXM_OFFSET(device_tree_ready, 0x040);
TXM_OFFSET(owner_opaque_048, 0x048);
TXM_OFFSET(research_enabled, 0x090);
TXM_OFFSET(device_policy, 0x128);
TXM_OFFSET(policy_address, 0x168);
TXM_OFFSET(signed_fn_1b1c8, 0x170);
TXM_OFFSET(owner_address, 0x178);
TXM_OFFSET(udid_text, 0x190);
TXM_OFFSET(context_address, 0x1c0);
TXM_OFFSET(debug_enabled, 0x1f3);
TXM_OFFSET(der_context, 0x1f8);
TXM_OFFSET(bootargs_address, 0x248);
TXM_OFFSET(mac_policy_flag, 0x260);
#undef TXM_OFFSET
#endif
