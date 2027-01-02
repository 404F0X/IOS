/* Normal APFS NXSB field consumer. Finite scalar C cases are generated from
 * the real KC words, never from observed register values or memory reads.
 *
 * After magic/length and the separate ordinary object checksum boundary,
 * the consumer checks object type/subtype/OID, block size, next OID,
 * checkpoint descriptor/data geometry and indices, incompatible flags,
 * required object IDs, checkpoint lengths and maximum filesystem count.
 * Its A70EAE8 helper checks the checkpoint extents against container bounds.
 */
#include "apfs_nx_header.h"
#define apfs_parent_reference apfs_nx_header_reference
#define APFS_PARENT_TRANSLATION APFS_NX_HEADER_TRANSLATION
#include "apfs_parent.c"
