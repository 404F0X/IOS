#include <stdint.h>
/* Readable normal empty-command-line policy projection. DT values and the
 * image's initial suppression flags are inputs; target instructions perform
 * the actual queries and stores on the retained component Bus. */
typedef struct {
    uint64_t percentage,interval_ns,suppression_flags,suppressed_disk_tier;
    uint64_t wakeups_rate,wakeups_interval,ustackshots_pct;
    uint64_t iomon_limit_mb,iomon_interval_secs,io_telemetry_limit;
} task_cpumon_policy;
void task_cpumon_defaults(unsigned has_percentage,uint64_t percentage,
    unsigned has_interval,uint64_t interval,uint32_t suppression,
    uint32_t disk_tier,task_cpumon_policy*out){
    if(!has_percentage)percentage=50;
    percentage=(uint8_t)percentage;
    if(percentage>100)percentage=100;
    if(!has_interval)interval=180;
    *out=(task_cpumon_policy){percentage,interval*UINT64_C(1000000000),suppression,
        suppression&2?2:disk_tier,150,300,70,20480,86400,10485760};
}
