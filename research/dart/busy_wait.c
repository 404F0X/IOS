/* Independent arithmetic for the actual SPTM DART BUSY wait.
 * Clock samples and wake events are caller inputs, never hardware completion.
 */
#include <stdint.h>

void dart_busy_deadline(uint64_t start, uint64_t frequency, uint64_t seconds,
                        uint64_t fraction, uint64_t denominator, uint64_t out[3]) {
    uint64_t hz=frequency&UINT64_C(0xffffffff);
    uint64_t part=hz*fraction;
    part=denominator?part/denominator:0;
    out[0]=part;out[1]=hz*seconds+part;out[2]=start+out[1];
}

uint64_t dart_busy_cmp(uint64_t now,uint64_t deadline) {
    uint64_t difference=now-deadline;
    unsigned n=(unsigned)(difference>>63);
    unsigned z=difference==0, c=now>=deadline;
    unsigned v=(unsigned)(((now^deadline)&(now^difference))>>63);
    return (uint64_t)((n<<3)|(z<<2)|(c<<1)|v)<<28;
}

uint32_t dart_busy_poll_result(uint64_t iteration,uint64_t limit) {
    return iteration>=limit;
}
