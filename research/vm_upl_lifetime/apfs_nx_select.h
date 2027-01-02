#ifndef APFS_NX_SELECT_H
#define APFS_NX_SELECT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define APFS_NX_SELECT_BLOCK_SIZE 4096u
#define APFS_NX_SELECT_NX_TYPE UINT32_C(0x80000001)
#define APFS_NX_SELECT_MAP_TYPE UINT32_C(0x4000000c)

enum apfs_nx_select_status {
    APFS_NX_SELECT_OK = 0,
    APFS_NX_SELECT_NOT_FOUND = 2,
    APFS_NX_SELECT_INVALID = 22,
    APFS_NX_SELECT_UNSUPPORTED = 45
};

/* Return 1 after filling a complete physical block. All other returns are
 * per-slot read failures: scanning continues, as in A7E9D70..A7E9DA4. */
typedef int (*apfs_nx_select_read)(void *context, uint64_t physical_block,
    uint8_t block[APFS_NX_SELECT_BLOCK_SIZE]);

typedef struct {
    uint32_t slot;                 /* UINT32_MAX when no candidate exists */
    uint32_t type;
    uint64_t xid;
    uint64_t physical_block;
    uint32_t read_attempts;
    uint32_t read_failures;
    uint32_t empty_slots;
    uint32_t wrong_types;
    uint32_t bad_checksums;
    uint32_t wrong_subtypes;
    uint32_t zero_xids;
} apfs_nx_select_result;

/* Independent normal-file-system implementation of A7E9C98..A7E9F58.
 * nxsb supplies block size (+0x24), descriptor count (+0x68, low 31 bits)
 * and the physical base (+0x70). Contiguous 4096-byte descriptor rings only;
 * the high-bit tree form is outside this API and returns UNSUPPORTED.
 * nxsb is an already validated header. It must remain stable during reads.
 *
 * Candidates require the complete NX or checkpoint-map type, valid APFS
 * Fletcher checksum, subtype zero and nonzero XID. Newer unsigned XID wins;
 * equal XID prefers NX over a map; equal XID and type selects the later slot.
 * No magic/UUID/OID or source-XID filter is present in the original scan.
 *
 * OK and NOT_FOUND write out. NOT_FOUND includes empty rings and rings whose
 * reads all fail; out then has slot UINT32_MAX and xid zero. Invalid and
 * unsupported calls leave out unchanged. There is no heap allocation, kernel
 * lock, diagnostic logger, device adapter, or machine-code dependency. */
enum apfs_nx_select_status apfs_nx_select(apfs_nx_select_read read,
    void *context, const uint8_t nxsb[APFS_NX_SELECT_BLOCK_SIZE],
    apfs_nx_select_result *out);

#ifdef __cplusplus
}
#endif
#endif
