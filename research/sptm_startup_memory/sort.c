/* Independent readable sorting oracle for the actual 24-byte pmap I/O rows.
 * The target comparator orders disjoint ranges and treats overlap as equal.
 * Insertion sort intentionally uses an algorithm independent of target qsort.
 */
#include <stddef.h>
#include <stdint.h>
typedef struct { uint64_t start, length, flags; } Range;
_Static_assert(sizeof(Range)==24, "target pmap I/O range layout");
int sptm_range_compare(const Range *a, const Range *b) {
    if (b->start+b->length <= a->start) return 1;
    return a->start+a->length <= b->start ? -1 : 0;
}
void sptm_range_sort(Range *rows, size_t count) {
    for (size_t i=1;i<count;i++) {
        Range current=rows[i];
        size_t at=i;
        while (at && sptm_range_compare(&rows[at-1],&current)>0) {
            rows[at]=rows[at-1];
            at--;
        }
        rows[at]=current;
    }
}
