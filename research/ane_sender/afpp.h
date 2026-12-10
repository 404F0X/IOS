#ifndef ANE_AFPP_H
#define ANE_AFPP_H
#include <stddef.h>
#include <stdint.h>

enum { AFPP_DESCRIPTOR_BYTES=48, AFPP_PACKET_BYTES=56 };
enum { AFPP_KNOWN_MODE=1, AFPP_KNOWN_PHYSICAL=2, AFPP_KNOWN_LENGTH=4 };
enum afpp_status { AFPP_READY=0, AFPP_NEEDS_INPUT=1, AFPP_DIAGNOSTIC=2,
                   AFPP_NEEDS_REMAINDER=3 };
enum afpp_operation { AFPP_NO_OPERATION=0, AFPP_READ=1, AFPP_ALLOCATE=2,
                      AFPP_ASSERT=3, AFPP_LOG=4 };

/* Explicit upstream IOSurface mapping/configuration input, not program data.
 * A zero field is usable only when its corresponding known bit is set. */
struct afpp_ap_input {
    uint64_t driver_mode_address;
    uint64_t surface_descriptor_address;
    uint64_t physical_address;
    uint64_t length;
    uint32_t known_fields;
    uint8_t driver_mode;
};
struct afpp_stop {
    uint64_t pc, address, argument;
    uint32_t width, operation;
};

/* Guest object layout for the fields consumed by 884bc..886fc. */
struct afpp_server {
    uint64_t vtable;
    uint32_t log_level;
    uint8_t reserved_00c[0x1a9-0x00c];
    uint8_t running;
    uint8_t reserved_1aa[0x5180-0x1aa];
    uint64_t scratch;
    uint8_t reserved_5188[0x5a70-0x5188];
    uint8_t loaded;
};
_Static_assert(offsetof(struct afpp_server,log_level)==8,"log_level offset");
_Static_assert(offsetof(struct afpp_server,running)==0x1a9,"running offset");
_Static_assert(offsetof(struct afpp_server,scratch)==0x5180,"scratch offset");
_Static_assert(offsetof(struct afpp_server,loaded)==0x5a70,"loaded offset");

/* Return zero when an external operation cannot be supplied. Allocation
 * returning address zero is an actual allocation failure, not unavailable. */
typedef int (*afpp_allocate_fn)(void *,uint64_t bytes,uint64_t *address);
typedef int (*afpp_read64_fn)(void *,uint64_t address,uint64_t *value);
struct afpp_services { void *context; afpp_allocate_fn allocate; afpp_read64_fn read64; };

int afpp_write_descriptor(uint8_t out[AFPP_DESCRIPTOR_BYTES],const struct afpp_ap_input *,struct afpp_stop *);
int afpp_write_packet(uint8_t out[AFPP_PACKET_BYTES],const struct afpp_ap_input *,struct afpp_stop *);
/* This prefix ends at the first program-mapping metadata read. If supplied,
 * its PA is returned separately and the next original PC is 88700. It does
 * not mark the server/controller loaded or execute program contents.
 * AFPP_DIAGNOSTIC stops at the diagnostic branch entry, before its logging,
 * optional singleton callbacks and ASSERT side effects. */
int afpp_server_prefix(struct afpp_server *,uint64_t command,uint64_t length,
                       const struct afpp_services *,uint64_t *program_pa,struct afpp_stop *);
#endif
