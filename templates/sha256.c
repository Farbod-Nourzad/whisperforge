/*
 * sha256.c - standard SHA-256 (FIPS 180-4). Generated project;
 * authorized school lab use ONLY.
 */
#include <windows.h>
#include "sha256.h"
#include "runtime.h"

static const DWORD WF_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

#define WF_ROTR(x, n) (((x) >> (n)) | ((x) << (32u - (n))))

static void wf_compress(DWORD h[8], const BYTE block[64]) {
    DWORD w[64];
    DWORD a, b, c, d, e, f, g, hh, t1, t2;
    int i;
    for (i = 0; i < 16; i++) {
        w[i] = ((DWORD)block[i * 4] << 24) | ((DWORD)block[i * 4 + 1] << 16) |
               ((DWORD)block[i * 4 + 2] << 8) | (DWORD)block[i * 4 + 3];
    }
    for (i = 16; i < 64; i++) {
        DWORD s0 = WF_ROTR(w[i - 15], 7) ^ WF_ROTR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        DWORD s1 = WF_ROTR(w[i - 2], 17) ^ WF_ROTR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3];
    e = h[4]; f = h[5]; g = h[6]; hh = h[7];
    for (i = 0; i < 64; i++) {
        DWORD S1 = WF_ROTR(e, 6) ^ WF_ROTR(e, 11) ^ WF_ROTR(e, 25);
        DWORD ch = (e & f) ^ ((~e) & g);
        DWORD S0 = WF_ROTR(a, 2) ^ WF_ROTR(a, 13) ^ WF_ROTR(a, 22);
        DWORD mj = (a & b) ^ (a & c) ^ (b & c);
        t1 = hh + S1 + ch + WF_K[i] + w[i];
        t2 = S0 + mj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void sha256(const BYTE* data, size_t len, BYTE out[32]) {
    static const DWORD init[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    DWORD h[8];
    BYTE block[128];
    size_t i, off, full, rem;
    unsigned long long bits = (unsigned long long)len * 8ull;
    for (i = 0; i < 8; i++) h[i] = init[i];
    full = len & ~(size_t)63;
    for (off = 0; off < full; off += 64) {
        wf_compress(h, data + off);
    }
    rem = len - full;
    wf_copy(block, data + full, rem);
    block[rem] = 0x80;
    if (rem + 1 <= 56) {
        wf_zero(block + rem + 1, 56 - rem - 1);
        /* length in bits, big endian */
        for (i = 0; i < 8; i++) block[56 + i] = (BYTE)((bits >> (56 - i * 8)) & 0xFFu);
        wf_compress(h, block);
    } else {
        wf_zero(block + rem + 1, 120 - rem - 1);
        for (i = 0; i < 8; i++) block[120 + i] = (BYTE)((bits >> (56 - i * 8)) & 0xFFu);
        wf_compress(h, block);
        wf_compress(h, block + 64);
    }
    for (i = 0; i < 8; i++) {
        out[i * 4]     = (BYTE)((h[i] >> 24) & 0xFFu);
        out[i * 4 + 1] = (BYTE)((h[i] >> 16) & 0xFFu);
        out[i * 4 + 2] = (BYTE)((h[i] >> 8) & 0xFFu);
        out[i * 4 + 3] = (BYTE)(h[i] & 0xFFu);
    }
}
