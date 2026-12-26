/**
 * @file
 * @brief Shared input handling for the optional parser fuzz harnesses.
 */
#ifndef TORMIN_FUZZ_SUPPORT_H
#define TORMIN_FUZZ_SUPPORT_H

#include <stddef.h>
#include <stdint.h>

/* Keep parser allocations bounded even when a corpus file is very large. */
#define TM_FUZZ_MAX_INPUT (1024u * 1024u)

/**
 * @brief Copy fuzzer bytes into a NUL-terminated allocation.
 * @param data Bytes supplied by libFuzzer (in).
 * @param size Number of bytes supplied by libFuzzer (in).
 * @return Newly allocated NUL-terminated bytes, or NULL on invalid/oversized
 *         input or allocation failure. The caller owns a non-NULL result.
 */
char * tm_fuzz_copy (const uint8_t * data, size_t size);

#endif
