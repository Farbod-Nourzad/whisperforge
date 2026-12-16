/*
 * aes.h - compact public-domain style AES-256 CBC decrypt (in place).
 * Generated project; authorized school lab use ONLY.
 */
#ifndef WF_AES_H
#define WF_AES_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

/* len must be a multiple of 16; decrypts data in place */
BOOL aes_cbc_decrypt(const BYTE key[32], const BYTE iv[16], BYTE* data, DWORD len);

#endif /* WF_AES_H */
