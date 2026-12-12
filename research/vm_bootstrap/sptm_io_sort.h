#ifndef VM_SPTM_IO_SORT_H
#define VM_SPTM_IO_SORT_H
#include <stddef.h>
#include <stdint.h>
/* Semantic boundary for the actual caller's 24-byte IO rows. The target's
 * generic qsort pointer/stack/PAC fault paths are separate implementation work. */
int vm_sptm_io_sort_rows(void *rows,size_t row_bytes,size_t count,
                        uint64_t *comparisons);
/* Same target qsort, comparator88750: descending u32 pages at row+16. */
int vm_sptm_region_sort_rows(void *rows,size_t row_bytes,size_t count,
                            uint64_t *comparisons);
#endif
