/**
 * @file
 * @brief Fuzz consensus document parsing and cleanup without backends.
 */
#include <stdlib.h>
#include "../../sources/tormin/protocol/dir-spec/consensus.h"
#include "fuzz_support.h"

int
LLVMFuzzerTestOneInput (const uint8_t * data, size_t size)
{
    char *       doc;
    tm_consensus cons;

    doc = tm_fuzz_copy(data, size);
    if (!doc)
        return 0;
    tm_consensus_init(&cons);
    (void) tm_consensus_parse(&cons, doc, size);
    tm_consensus_free(&cons);
    free(doc);
    return 0;
}
