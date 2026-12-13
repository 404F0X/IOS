#ifndef PMAP_BOOTSTRAP_STARTUP_TABLE_H
#define PMAP_BOOTSTRAP_STARTUP_TABLE_H

#include <stddef.h>
#include <stdint.h>

typedef int (*vm_boot_startup_sign)(void *context, uint64_t pointer,
                                    uint64_t modifier, uint64_t *value);

typedef struct {
    uint64_t records;
    uint64_t functions;
    uint64_t arguments;
    uint64_t null_arguments;
    uint64_t sign_requests;
    uint64_t failed_offset;
} vm_boot_startup_table_result;

/* Decode the original 21G93 __init_entry_set bytes, retaining record order
 * and both 32-bit scalar fields. cache_base is the format8 collection base
 * (0xfffffe0007004000), not K. The signer supplies the recipient software
 * IA operation; failure stops at failed_offset without inventing a value.
 * Returns zero on success or a negative value for invalid input/signing. */
int vm_boot_startup_table(const unsigned char *raw, size_t bytes,
                          uint64_t cache_base, vm_boot_startup_sign sign,
                          void *context, unsigned char *out,
                          vm_boot_startup_table_result *result);

/* The real static startup_entry_cur initializer is unauthenticated format8.
 * This decodes that declaration; it does not advance a runtime cursor. */
int vm_boot_startup_cursor(const unsigned char raw[8], uint64_t cache_base,
                           uint64_t *value);

#endif
