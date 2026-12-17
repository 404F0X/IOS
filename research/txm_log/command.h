#ifndef TXM_LOG_COMMAND_H
#define TXM_LOG_COMMAND_H
#include <stddef.h>
#include <stdint.h>

/* A length-delimited wire view. Completeness is deliberately independent of
 * whether a NUL is present in the available portion of the command field. */
typedef struct {
    uint64_t pointer, length, capacity, total, available;
    uint32_t revision, complete;
} txm_command_view;
int txm_command_project(const uint8_t *,size_t,uint64_t,txm_command_view *);

typedef int (*txm_command_read)(void *,uint32_t,uint64_t,unsigned,uint8_t *);
typedef int (*txm_command_write)(void *,uint32_t,uint64_t,unsigned,const uint8_t *);
typedef struct {
    uint64_t address, length, missing;
    uint32_t stop, width, vectors, published;
} txm_command_result;

/* Original pointer publication and separate length-reader entry. No command
 * contents, arguments or options are emitted by either component. */
int txm_command_publish(txm_command_read,txm_command_write,void *,uint64_t,uint64_t,
                        txm_command_result *);
int txm_command_length(txm_command_read,void *,uint64_t,uint64_t,txm_command_result *);
int txm_vector_length(txm_command_read,void *,uint64_t,uint64_t,txm_command_result *);
#endif
