/*
 * sha256.h - standard SHA-256 (FIPS 180-4).
 * Generated project; authorized school lab use ONLY.
 */
#ifndef WF_SHA256_H
#define WF_SHA256_H

#include <stddef.h>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

void sha256(const BYTE* data, size_t len, BYTE out[32]);

#endif /* WF_SHA256_H */
