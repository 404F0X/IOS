#ifndef TXM_MONITOR_RANGE_H
#define TXM_MONITOR_RANGE_H
#include "boot_range.h"
#include "../vm_bootstrap/monitor_regions.h"

typedef struct { uint64_t monitor,count_pa,rows_pa; } txm_monitor_range_options;
typedef struct {
    uint64_t physical,bytes,rounded,pages,end,rounded_end;
    uint64_t catalog_count,examined,start_matches,exact_matches,covering_matches,overlap_matches,name_matches;
    uint64_t image_index,image_pa,image_va,image_pages,image_bytes,image_end,image_va_end;
    uint64_t offset_in_image,bytes_remaining,rounded_remaining;
    uint64_t region_count,region_matches,region_index,region_pa,region_va,region_bytes,region_end;
    uint64_t range_va,range_va_end,translated_pa,reads,read_bytes,missing,width;
    uint32_t stage,memory_status,status,missing_is_physical;
    char name[40];
} txm_monitor_range_result;
enum txm_monitor_range_status {
    TXM_RANGE_OK,TXM_RANGE_UNREADABLE,TXM_RANGE_LAYOUT,TXM_RANGE_NOT_FOUND,
    TXM_RANGE_AMBIGUOUS,TXM_RANGE_REGION_ABSENT,TXM_RANGE_REGION_AMBIGUOUS,
    TXM_RANGE_ADDRESS_MISMATCH
};

/* Pass &startup_metadata.range from the already-completed ordinary ADT read.
 * Only physical/bytes/rounded are consumed. The callback convention matches
 * txm_monitor_input; here it exposes physical bytes, including a live
 * vm_monitor_published_read view. The24-byte table provides VA translation.
 * Reads are restricted to table records, the40-byte inventory and names;
 * the described range is never dereferenced. No external service is called.
 * A zero result means one covering image and one consistent region alias.
 * Other statuses retain counts/partial descriptions and precise read failure.
 */
int txm_monitor_range(const txm_boot_range *,vm_monitor_read,void *,
                      const txm_monitor_range_options *,txm_monitor_range_result *);
#endif
