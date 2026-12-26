/**
 * @file
 * @brief Fuzz binary Tor certificate parsing without backends.
 */
#include "../../sources/tormin/protocol/tor-spec/cert.h"

int
LLVMFuzzerTestOneInput (const uint8_t * data, size_t size)
{
    tm_torcert cert = {0};

    /* The parsed signature is borrowed from data and needs no cleanup. */
    (void) tm_torcert_parse(data, size, &cert);
    return 0;
}
