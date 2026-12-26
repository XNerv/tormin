/**
 * @file
 * @brief Fuzz authority-key document parsing and cleanup without backends.
 *
 * With no registered crypto backend, complete certificates are rejected at
 * their verification step; the harness still exercises document scanning and
 * all partial-state cleanup paths reachable before that step.
 */
#include <stdlib.h>
#include "../../sources/tormin/protocol/dir-spec/authcerts.h"
#include "fuzz_support.h"

int
LLVMFuzzerTestOneInput (const uint8_t * data, size_t size)
{
    char *      doc;
    tm_authkeys auth;

    doc = tm_fuzz_copy(data, size);
    if (!doc)
        return 0;
    tm_authkeys_init(&auth);
    (void) tm_authkeys_parse(&auth, doc, size);
    tm_authkeys_free(&auth);
    free(doc);
    return 0;
}
