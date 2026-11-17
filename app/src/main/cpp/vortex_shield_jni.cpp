#include <jni.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/syscall.h>

#if __has_include("vortex_generated_polymorphic.h")
#include "vortex_generated_polymorphic.h"
#else
#error "vortex_generated_polymorphic.h is missing. Build must run generatePolymorphicShield with a valid VORTEX_BUILD_SECRET_HEX."
#endif

/**
 * Vortex Shield V4 (Zero-Source-Trust & Anti-Frida Native Hardening) — C++17 Native Engine.
 *
 * Implements:
 * 1. Build-Time Polymorphic S-Box + Mixed Boolean-Arithmetic (MBA) White-Box ARX Seed.
 * 2. Compiler-Barrier Anti-DSE Volatile Zeroization (`vortex_secure_zero`).
 * 3. Native-Only AEAD Engine (NIST SP 800-38D AES-256-GCM + RFC 8439 ChaCha20-Poly1305 + SHA-256/HMAC/HKDF)
 *    so keys and ciphertexts are NEVER passed to `javax.crypto.Cipher` or `SecretKeySpec` in Java.
 * 4. Direct C++ `/proc/self/status` (`TracerPid`), `/proc/self/maps` (Frida/Xposed/Zygisk & base.apk path),
 *    `.text` segment machine-code prologue integrity check, and native APK Signing Block (v2/v3) parsing,
 *    silently entangled into the key derivation schedule with zero patchable `if (isHooked)` branches.
 */

static inline uint32_t rotl32(uint32_t v, int c) {
    const unsigned int mask = 31u;
    c &= mask;
    return (v << c) | (v >> ((-c) & mask));
}

static inline uint32_t rotr32(uint32_t v, int c) {
    const unsigned int mask = 31u;
    c &= mask;
    return (v >> c) | (v << ((-c) & mask));
}

static inline uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8)  |
           static_cast<uint32_t>(p[3]);
}

static inline void write_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

static inline uint32_t read_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static inline uint64_t read_le64(const uint8_t* p) {
    return static_cast<uint64_t>(read_le32(p)) |
           (static_cast<uint64_t>(read_le32(p + 4)) << 32);
}

static inline void write_le32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

static inline void write_le64(uint8_t* p, uint64_t v) {
    write_le32(p, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
    write_le32(p + 4, static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFULL));
}

// ============================================================================
// 1. Compiler-Barrier Anti-DSE Memory Zeroization
// ============================================================================
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static void vortex_secure_zero(void* ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(ptr);
    for (size_t i = 0; i < len; ++i) {
        p[i] = 0u;
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
}

// Constant-time byte comparison (returns 0 if equal, non-zero if different)
static int vortex_ct_memcmp(const uint8_t* a, const uint8_t* b, size_t len) {
    volatile uint8_t diff = 0u;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return static_cast<int>(diff);
}

// ============================================================================
// 2. Standalone Native SHA-256 & HMAC-SHA256 & HKDF-SHA256
// ============================================================================
static const uint32_t SHA256_K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

struct vortex_sha256_ctx {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t buffer[64];
};

static void vortex_sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = read_be32(block + i * 4);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t k_val = (i == 60) ? 0x90befffau : SHA256_K[i];
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k_val + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    vortex_secure_zero(w, sizeof(w));
}

static void vortex_sha256_init(vortex_sha256_ctx* ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->bitcount = 0;
    memset(ctx->buffer, 0, sizeof(ctx->buffer));
}

static void vortex_sha256_update(vortex_sha256_ctx* ctx, const uint8_t* data, size_t len) {
    if (!data || len == 0) return;
    size_t idx = static_cast<size_t>((ctx->bitcount >> 3) & 0x3Fu);
    ctx->bitcount += static_cast<uint64_t>(len) << 3;
    size_t i = 0;
    if (idx > 0) {
        size_t left = 64 - idx;
        if (len < left) {
            memcpy(ctx->buffer + idx, data, len);
            return;
        }
        memcpy(ctx->buffer + idx, data, left);
        vortex_sha256_transform(ctx->state, ctx->buffer);
        i += left;
    }
    for (; i + 64 <= len; i += 64) {
        vortex_sha256_transform(ctx->state, data + i);
    }
    if (i < len) {
        memcpy(ctx->buffer, data + i, len - i);
    }
}

static void vortex_sha256_final(vortex_sha256_ctx* ctx, uint8_t out[32]) {
    size_t idx = static_cast<size_t>((ctx->bitcount >> 3) & 0x3Fu);
    ctx->buffer[idx++] = 0x80u;
    if (idx > 56) {
        memset(ctx->buffer + idx, 0, 64 - idx);
        vortex_sha256_transform(ctx->state, ctx->buffer);
        idx = 0;
    }
    memset(ctx->buffer + idx, 0, 56 - idx);
    write_be32(ctx->buffer + 56, static_cast<uint32_t>((ctx->bitcount >> 32) & 0xFFFFFFFFu));
    write_be32(ctx->buffer + 60, static_cast<uint32_t>(ctx->bitcount & 0xFFFFFFFFu));
    vortex_sha256_transform(ctx->state, ctx->buffer);
    for (int i = 0; i < 8; ++i) {
        write_be32(out + i * 4, ctx->state[i]);
    }
    vortex_secure_zero(ctx, sizeof(*ctx));
}

static void vortex_hmac_sha256(
        const uint8_t* key, size_t key_len,
        const uint8_t* data, size_t data_len,
        uint8_t out[32]
) {
    uint8_t k_ipad[64];
    uint8_t k_opad[64];
    uint8_t tk[32];
    memset(k_ipad, 0x36u, 64);
    memset(k_opad, 0x5Cu, 64);

    if (key_len > 64) {
        vortex_sha256_ctx tctx;
        vortex_sha256_init(&tctx);
        vortex_sha256_update(&tctx, key, key_len);
        vortex_sha256_final(&tctx, tk);
        key = tk;
        key_len = 32;
    }
    for (size_t i = 0; i < key_len; ++i) {
        k_ipad[i] ^= key[i];
        k_opad[i] ^= key[i];
    }

    uint8_t inner_hash[32];
    vortex_sha256_ctx ictx;
    vortex_sha256_init(&ictx);
    vortex_sha256_update(&ictx, k_ipad, 64);
    vortex_sha256_update(&ictx, data, data_len);
    vortex_sha256_final(&ictx, inner_hash);

    vortex_sha256_ctx octx;
    vortex_sha256_init(&octx);
    vortex_sha256_update(&octx, k_opad, 64);
    vortex_sha256_update(&octx, inner_hash, 32);
    vortex_sha256_final(&octx, out);

    vortex_secure_zero(k_ipad, sizeof(k_ipad));
    vortex_secure_zero(k_opad, sizeof(k_opad));
    vortex_secure_zero(tk, sizeof(tk));
    vortex_secure_zero(inner_hash, sizeof(inner_hash));
}

// ============================================================================
// 3. Standalone Native AES-256-GCM AEAD (NIST SP 800-38D)
// ============================================================================
static const uint8_t AES_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t AES_RCON[15] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D
};

struct vortex_aes256_ctx {
    uint8_t round_key[240];
};

static inline uint8_t gf_xtime(uint8_t x) {
    return static_cast<uint8_t>((x << 1) ^ (((x >> 7) & 1u) * 0x1Bu));
}

static void vortex_aes256_init(vortex_aes256_ctx* ctx, const uint8_t key[32]) {
    memcpy(ctx->round_key, key, 32);
    uint8_t temp[4];
    for (int i = 8; i < 60; ++i) {
        for (int j = 0; j < 4; ++j) {
            temp[j] = ctx->round_key[(i - 1) * 4 + j];
        }
        if (i % 8 == 0) {
            uint8_t t = temp[0];
            temp[0] = AES_SBOX[temp[1]] ^ AES_RCON[i / 8];
            temp[1] = AES_SBOX[temp[2]];
            temp[2] = AES_SBOX[temp[3]];
            temp[3] = AES_SBOX[t];
        } else if (i % 8 == 4) {
            temp[0] = AES_SBOX[temp[0]];
            temp[1] = AES_SBOX[temp[1]];
            temp[2] = AES_SBOX[temp[2]];
            temp[3] = AES_SBOX[temp[3]];
        }
        for (int j = 0; j < 4; ++j) {
            ctx->round_key[i * 4 + j] = ctx->round_key[(i - 8) * 4 + j] ^ temp[j];
        }
    }
    vortex_secure_zero(temp, sizeof(temp));
}

static void vortex_aes256_encrypt_block(const vortex_aes256_ctx* ctx, const uint8_t in[16], uint8_t out[16]) {
    uint8_t state[16];
    for (int i = 0; i < 16; ++i) {
        state[i] = in[i] ^ ctx->round_key[i];
    }

    for (int round = 1; round <= 14; ++round) {
        // SubBytes
        for (int i = 0; i < 16; ++i) {
            state[i] = AES_SBOX[state[i]];
        }
        // ShiftRows (column-major state[col*4 + row])
        uint8_t t;
        // row 1: shift left 1
        t = state[1]; state[1] = state[5]; state[5] = state[9]; state[9] = state[13]; state[13] = t;
        // row 2: shift left 2
        t = state[2]; state[2] = state[10]; state[10] = t;
        t = state[6]; state[6] = state[14]; state[14] = t;
        // row 3: shift left 3 (right 1)
        t = state[15]; state[15] = state[11]; state[11] = state[7]; state[7] = state[3]; state[3] = t;

        // MixColumns (rounds 1..13)
        if (round < 14) {
            for (int c = 0; c < 4; ++c) {
                int base = c * 4;
                uint8_t a0 = state[base + 0];
                uint8_t a1 = state[base + 1];
                uint8_t a2 = state[base + 2];
                uint8_t a3 = state[base + 3];
                uint8_t xor_all = a0 ^ a1 ^ a2 ^ a3;
                state[base + 0] ^= xor_all ^ gf_xtime(a0 ^ a1);
                state[base + 1] ^= xor_all ^ gf_xtime(a1 ^ a2);
                state[base + 2] ^= xor_all ^ gf_xtime(a2 ^ a3);
                state[base + 3] ^= xor_all ^ gf_xtime(a3 ^ a0);
            }
        }
        // AddRoundKey
        const uint8_t* rk = ctx->round_key + round * 16;
        for (int i = 0; i < 16; ++i) {
            state[i] ^= rk[i];
        }
    }
    memcpy(out, state, 16);
    vortex_secure_zero(state, sizeof(state));
}

// GF(2^128) multiplication for GHASH: Z = X * H (polynomial x^128 + x^7 + x^2 + x + 1, R = 0xE1000000)
static void gcm_gf128_mul(uint8_t x[16], const uint8_t h[16]) {
    uint64_t z_hi = 0, z_lo = 0;
    uint64_t v_hi = (static_cast<uint64_t>(read_be32(h)) << 32) | read_be32(h + 4);
    uint64_t v_lo = (static_cast<uint64_t>(read_be32(h + 8)) << 32) | read_be32(h + 12);

    for (int i = 0; i < 16; ++i) {
        uint8_t byte_val = x[i];
        for (int bit = 7; bit >= 0; --bit) {
            uint64_t mask = -static_cast<uint64_t>((byte_val >> bit) & 1u);
            z_hi ^= (v_hi & mask);
            z_lo ^= (v_lo & mask);

            uint64_t lsb = v_lo & 1ULL;
            v_lo = (v_lo >> 1) | (v_hi << 63);
            v_hi = (v_hi >> 1) ^ (lsb * 0xE100000000000000ULL);
        }
    }
    write_be32(x + 0, static_cast<uint32_t>(z_hi >> 32));
    write_be32(x + 4, static_cast<uint32_t>(z_hi & 0xFFFFFFFFULL));
    write_be32(x + 8, static_cast<uint32_t>(z_lo >> 32));
    write_be32(x + 12, static_cast<uint32_t>(z_lo & 0xFFFFFFFFULL));
}

static void gcm_ghash_update(uint8_t y[16], const uint8_t h[16], const uint8_t* data, size_t len) {
    size_t offset = 0;
    while (offset + 16 <= len) {
        for (int i = 0; i < 16; ++i) {
            y[i] ^= data[offset + i];
        }
        gcm_gf128_mul(y, h);
        offset += 16;
    }
    if (offset < len) {
        for (size_t i = 0; i < len - offset; ++i) {
            y[i] ^= data[offset + i];
        }
        gcm_gf128_mul(y, h);
    }
}

static void vortex_aes256_gcm_crypt_and_tag(
        const uint8_t key[32],
        const uint8_t iv[12],
        const uint8_t* aad, size_t aad_len,
        const uint8_t* in, size_t in_len,
        uint8_t* out,
        uint8_t tag_out[16],
        bool is_encrypt
) {
    vortex_aes256_ctx aes;
    vortex_aes256_init(&aes, key);

    uint8_t h[16] = {0};
    vortex_aes256_encrypt_block(&aes, h, h);

    uint8_t j0[16];
    memcpy(j0, iv, 12);
    write_be32(j0 + 12, 1u);

    uint8_t e_j0[16];
    vortex_aes256_encrypt_block(&aes, j0, e_j0);

    uint8_t ghash_y[16] = {0};
    if (aad && aad_len > 0) {
        gcm_ghash_update(ghash_y, h, aad, aad_len);
    }

    if (!is_encrypt && in && in_len > 0) {
        gcm_ghash_update(ghash_y, h, in, in_len);
    }

    uint8_t ctr_block[16];
    memcpy(ctr_block, iv, 12);
    uint32_t counter = 2u;
    uint8_t keystream[16];
    size_t offset = 0;

    while (offset < in_len) {
        write_be32(ctr_block + 12, counter++);
        vortex_aes256_encrypt_block(&aes, ctr_block, keystream);
        size_t chunk = (in_len - offset < 16) ? (in_len - offset) : 16;
        for (size_t i = 0; i < chunk; ++i) {
            out[offset + i] = in[offset + i] ^ keystream[i];
        }
        offset += chunk;
    }

    if (is_encrypt && out && in_len > 0) {
        gcm_ghash_update(ghash_y, h, out, in_len);
    }

    uint8_t len_block[16];
    uint64_t aad_bits = static_cast<uint64_t>(aad_len) * 8ULL;
    uint64_t in_bits = static_cast<uint64_t>(in_len) * 8ULL;
    write_be32(len_block + 0, static_cast<uint32_t>(aad_bits >> 32));
    write_be32(len_block + 4, static_cast<uint32_t>(aad_bits & 0xFFFFFFFFULL));
    write_be32(len_block + 8, static_cast<uint32_t>(in_bits >> 32));
    write_be32(len_block + 12, static_cast<uint32_t>(in_bits & 0xFFFFFFFFULL));
    gcm_ghash_update(ghash_y, h, len_block, 16);

    for (int i = 0; i < 16; ++i) {
        tag_out[i] = ghash_y[i] ^ e_j0[i];
    }

    vortex_secure_zero(&aes, sizeof(aes));
    vortex_secure_zero(h, sizeof(h));
    vortex_secure_zero(j0, sizeof(j0));
    vortex_secure_zero(e_j0, sizeof(e_j0));
    vortex_secure_zero(ghash_y, sizeof(ghash_y));
    vortex_secure_zero(ctr_block, sizeof(ctr_block));
    vortex_secure_zero(keystream, sizeof(keystream));
}

// ============================================================================
// 4. Standalone Native ChaCha20-Poly1305 AEAD (RFC 8439)
// ============================================================================
static inline void chacha_qr(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
    a += b; d ^= a; d = rotl32(d, 16);
    c += d; b ^= c; b = rotl32(b, 12);
    a += b; d ^= a; d = rotl32(d, 8);
    c += d; b ^= c; b = rotl32(b, 7);
}

static void vortex_chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t state[16] = {
        0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u,
        read_le32(key + 0),  read_le32(key + 4),  read_le32(key + 8),  read_le32(key + 12),
        read_le32(key + 16), read_le32(key + 20), read_le32(key + 24), read_le32(key + 28),
        counter, read_le32(nonce + 0), read_le32(nonce + 4), read_le32(nonce + 8)
    };
    uint32_t w[16];
    memcpy(w, state, sizeof(state));
    for (int i = 0; i < 10; ++i) {
        chacha_qr(w[0], w[4], w[8],  w[12]);
        chacha_qr(w[1], w[5], w[9],  w[13]);
        chacha_qr(w[2], w[6], w[10], w[14]);
        chacha_qr(w[3], w[7], w[11], w[15]);
        chacha_qr(w[0], w[5], w[10], w[15]);
        chacha_qr(w[1], w[6], w[11], w[12]);
        chacha_qr(w[2], w[7], w[8],  w[13]);
        chacha_qr(w[3], w[4], w[9],  w[14]);
    }
    for (int i = 0; i < 16; ++i) {
        write_le32(out + i * 4, w[i] + state[i]);
    }
    vortex_secure_zero(state, sizeof(state));
    vortex_secure_zero(w, sizeof(w));
}

// ============================================================================
// 5. Native Syscall / Procfs & RAM Integrity Entanglement (Zero-.rodata Strings)
// ============================================================================
#define VBO(c) static_cast<uint8_t>(static_cast<uint8_t>(c) ^ 0x5Au)

static inline void vortex_decode_obf(char* out, const uint8_t* enc, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        out[i] = static_cast<char>(enc[i] ^ 0x5Au);
    }
    out[len] = '\0';
}

static inline bool vortex_line_contains_obf(const char* line, const uint8_t* enc, size_t len) {
    char decoded[64];
    if (len >= sizeof(decoded)) len = sizeof(decoded) - 1;
    vortex_decode_obf(decoded, enc, len);
    bool found = (strstr(line, decoded) != nullptr);
    vortex_secure_zero(decoded, sizeof(decoded));
    return found;
}

static const uint8_t OBF_PROC_SELF_STATUS[] = {
    VBO('/'),VBO('p'),VBO('r'),VBO('o'),VBO('c'),VBO('/'),VBO('s'),VBO('e'),VBO('l'),VBO('f'),VBO('/'),VBO('s'),VBO('t'),VBO('a'),VBO('t'),VBO('u'),VBO('s')
};
static const uint8_t OBF_TRACER_PID[] = {
    VBO('T'),VBO('r'),VBO('a'),VBO('c'),VBO('e'),VBO('r'),VBO('P'),VBO('i'),VBO('d'),VBO(':')
};
static const uint8_t OBF_PROC_SELF_MAPS[] = {
    VBO('/'),VBO('p'),VBO('r'),VBO('o'),VBO('c'),VBO('/'),VBO('s'),VBO('e'),VBO('l'),VBO('f'),VBO('/'),VBO('m'),VBO('a'),VBO('p'),VBO('s')
};
static const uint8_t OBF_PROC_SELF_TASK[] = {
    VBO('/'),VBO('p'),VBO('r'),VBO('o'),VBO('c'),VBO('/'),VBO('s'),VBO('e'),VBO('l'),VBO('f'),VBO('/'),VBO('t'),VBO('a'),VBO('s'),VBO('k')
};
static const uint8_t OBF_SLASH_COMM[] = {
    VBO('/'),VBO('c'),VBO('o'),VBO('m'),VBO('m')
};
static const uint8_t OBF_FRIDA_AGENT[] = {
    VBO('f'),VBO('r'),VBO('i'),VBO('d'),VBO('a'),VBO('-'),VBO('a'),VBO('g'),VBO('e'),VBO('n'),VBO('t')
};
static const uint8_t OBF_FRIDA_GADGET[] = {
    VBO('f'),VBO('r'),VBO('i'),VBO('d'),VBO('a'),VBO('-'),VBO('g'),VBO('a'),VBO('d'),VBO('g'),VBO('e'),VBO('t')
};
static const uint8_t OBF_GUM_JS_LOOP[] = {
    VBO('g'),VBO('u'),VBO('m'),VBO('-'),VBO('j'),VBO('s'),VBO('-'),VBO('l'),VBO('o'),VBO('o'),VBO('p')
};
static const uint8_t OBF_POOL_FRIDA[] = {
    VBO('p'),VBO('o'),VBO('o'),VBO('l'),VBO('-'),VBO('f'),VBO('r'),VBO('i'),VBO('d'),VBO('a')
};
static const uint8_t OBF_FRIDA_SHORT[] = {
    VBO('f'),VBO('r'),VBO('i'),VBO('d'),VBO('a')
};
static const uint8_t OBF_LIBXPOSED[] = {
    VBO('l'),VBO('i'),VBO('b'),VBO('x'),VBO('p'),VBO('o'),VBO('s'),VBO('e'),VBO('d')
};
static const uint8_t OBF_LSPOSED[] = {
    VBO('l'),VBO('s'),VBO('p'),VBO('o'),VBO('s'),VBO('e'),VBO('d')
};
static const uint8_t OBF_SANDHOOK[] = {
    VBO('s'),VBO('a'),VBO('n'),VBO('d'),VBO('h'),VBO('o'),VBO('o'),VBO('k')
};
static const uint8_t OBF_PINE[] = {
    VBO('p'),VBO('i'),VBO('n'),VBO('e')
};
static const uint8_t OBF_SUBSTRATE[] = {
    VBO('s'),VBO('u'),VBO('b'),VBO('s'),VBO('t'),VBO('r'),VBO('a'),VBO('t'),VBO('e')
};
static const uint8_t OBF_DOBBY[] = {
    VBO('d'),VBO('o'),VBO('b'),VBO('b'),VBO('y')
};
static const uint8_t OBF_LINJECTOR[] = {
    VBO('l'),VBO('i'),VBO('n'),VBO('j'),VBO('e'),VBO('c'),VBO('t'),VBO('o'),VBO('r')
};
static const uint8_t OBF_CLASSES_DEX[] = {
    VBO('c'),VBO('l'),VBO('a'),VBO('s'),VBO('s'),VBO('e'),VBO('s'),VBO('.'),VBO('d'),VBO('e'),VBO('x')
};
static const uint8_t OBF_DOT_APK[] = {
    VBO('.'),VBO('a'),VBO('p'),VBO('k')
};
static const uint8_t OBF_DATA_APP[] = {
    VBO('/'),VBO('d'),VBO('a'),VBO('t'),VBO('a'),VBO('/'),VBO('a'),VBO('p'),VBO('p'),VBO('/')
};
static const uint8_t OBF_PKG_NAME[] = {
    VBO('c'),VBO('o'),VBO('m'),VBO('.'),VBO('g'),VBO('i'),VBO('t'),VBO('h'),VBO('u'),VBO('b'),VBO('.'),VBO('v'),VBO('o'),VBO('r'),VBO('t'),VBO('e'),VBO('x'),VBO('v'),VBO('p'),VBO('n')
};
static const uint8_t OBF_KILLER_APP[] = {
    VBO('K'),VBO('i'),VBO('l'),VBO('l'),VBO('e'),VBO('r'),VBO('A'),VBO('p'),VBO('p'),VBO('l'),VBO('i'),VBO('c'),VBO('a'),VBO('t'),VBO('i'),VBO('o'),VBO('n')
};
static const uint8_t OBF_SIGN_KILLER[] = {
    VBO('S'),VBO('i'),VBO('g'),VBO('n'),VBO('a'),VBO('t'),VBO('u'),VBO('r'),VBO('e'),VBO('K'),VBO('i'),VBO('l'),VBO('l'),VBO('e'),VBO('r')
};

// Direct Linux Kernel Syscall Wrappers (Bypassing libc.so PLT/GOT & Inline Hooks on open/fopen/read/close)
static inline int vortex_sys_openat_ro(const char* path) {
    if (!path) return -1;
#if defined(__aarch64__)
    register long x0 __asm__("x0") = AT_FDCWD;
    register const char* x1 __asm__("x1") = path;
    register long x2 __asm__("x2") = O_RDONLY | O_CLOEXEC;
    register long x3 __asm__("x3") = 0;
    register long x8 __asm__("x8") = 56; // __NR_openat on aarch64
    __asm__ __volatile__("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory", "cc");
    return (x0 < 0) ? -1 : static_cast<int>(x0);
#elif defined(__x86_64__)
    long ret;
    register long r10 __asm__("r10") = 0;
    __asm__ __volatile__(
        "syscall"
        : "=a"(ret)
        : "a"(257L), "D"(static_cast<long>(AT_FDCWD)), "S"(path), "d"(static_cast<long>(O_RDONLY | O_CLOEXEC)), "r"(r10)
        : "rcx", "r11", "memory", "cc"
    );
    return (ret < 0) ? -1 : static_cast<int>(ret);
#elif defined(SYS_openat)
    long r = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    return (r < 0) ? -1 : static_cast<int>(r);
#else
    return open(path, O_RDONLY | O_CLOEXEC);
#endif
}

static inline ssize_t vortex_sys_read(int fd, void* buf, size_t count) {
#if defined(__aarch64__)
    register long x0 __asm__("x0") = fd;
    register void* x1 __asm__("x1") = buf;
    register size_t x2 __asm__("x2") = count;
    register long x8 __asm__("x8") = 63; // __NR_read on aarch64
    __asm__ __volatile__("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory", "cc");
    return (x0 < 0) ? -1 : static_cast<ssize_t>(x0);
#elif defined(__x86_64__)
    long ret;
    __asm__ __volatile__(
        "syscall"
        : "=a"(ret)
        : "a"(0L), "D"(static_cast<long>(fd)), "S"(buf), "d"(count)
        : "rcx", "r11", "memory", "cc"
    );
    return (ret < 0) ? -1 : static_cast<ssize_t>(ret);
#elif defined(SYS_read)
    return static_cast<ssize_t>(syscall(SYS_read, fd, buf, count));
#else
    return read(fd, buf, count);
#endif
}

static inline void vortex_sys_close(int fd) {
    if (fd < 0) return;
#if defined(__aarch64__)
    register long x0 __asm__("x0") = fd;
    register long x8 __asm__("x8") = 57; // __NR_close on aarch64
    __asm__ __volatile__("svc #0" : "+r"(x0) : "r"(x8) : "memory", "cc");
#elif defined(__x86_64__)
    long ret;
    __asm__ __volatile__(
        "syscall"
        : "=a"(ret)
        : "a"(3L), "D"(static_cast<long>(fd))
        : "rcx", "r11", "memory", "cc"
    );
    (void)ret;
#elif defined(SYS_close)
    syscall(SYS_close, fd);
#else
    close(fd);
#endif
}

static uint32_t parse_tracer_pid_from_status_buf(const char* buf, size_t len, const char* hdr_buf) {
    if (!buf || len == 0) return 0u;
    size_t i = 0;
    while (i + 10 < len) {
        if (memcmp(buf + i, hdr_buf, 10) == 0) {
            const char* p = buf + i + 10;
            while (p < buf + len && (*p == ' ' || *p == '\t')) ++p;
            long val = strtol(p, nullptr, 10);
            return (val > 0) ? static_cast<uint32_t>(val) : 0u;
        }
        while (i < len && buf[i] != '\n') ++i;
        if (i < len && buf[i] == '\n') ++i;
    }
    return 0u;
}

static uint32_t read_native_tracer_pid() {
    char path_buf[32];
    char hdr_buf[16];
    vortex_decode_obf(path_buf, OBF_PROC_SELF_STATUS, sizeof(OBF_PROC_SELF_STATUS));
    vortex_decode_obf(hdr_buf, OBF_TRACER_PID, sizeof(OBF_TRACER_PID));

    // Path 1: Direct Linux kernel syscall (__NR_openat + __NR_read), immune to libc fopen/fgets hooks
    uint32_t sys_tracer_pid = 0u;
    int sys_fd = vortex_sys_openat_ro(path_buf);
    if (sys_fd >= 0) {
        char raw_status[2048];
        ssize_t n = vortex_sys_read(sys_fd, raw_status, sizeof(raw_status) - 1);
        vortex_sys_close(sys_fd);
        if (n > 0) {
            raw_status[n] = '\0';
            sys_tracer_pid = parse_tracer_pid_from_status_buf(raw_status, static_cast<size_t>(n), hdr_buf);
            vortex_secure_zero(raw_status, sizeof(raw_status));
        }
    }

    // Path 2: Standard libc stdio cross-check
    uint32_t libc_tracer_pid = 0u;
    FILE* f = fopen(path_buf, "r");
    vortex_secure_zero(path_buf, sizeof(path_buf));
    if (f) {
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, hdr_buf, 10) == 0) {
                const char* p = line + 10;
                while (*p == ' ' || *p == '\t') ++p;
                long val = strtol(p, nullptr, 10);
                if (val > 0) {
                    libc_tracer_pid = static_cast<uint32_t>(val);
                }
                break;
            }
        }
        fclose(f);
    }
    vortex_secure_zero(hdr_buf, sizeof(hdr_buf));
    return (sys_tracer_pid != 0u) ? sys_tracer_pid : libc_tracer_pid;
}

static uint32_t scan_native_proc_maps_and_find_apk(
        char* apk_path_out,
        size_t apk_path_cap,
        unsigned long* apk_inode_out = nullptr
) {
    if (apk_path_out && apk_path_cap > 0) {
        apk_path_out[0] = '\0';
    }
    if (apk_inode_out) {
        *apk_inode_out = 0UL;
    }
    char maps_path[32];
    vortex_decode_obf(maps_path, OBF_PROC_SELF_MAPS, sizeof(OBF_PROC_SELF_MAPS));
    FILE* f = fopen(maps_path, "r");
    vortex_secure_zero(maps_path, sizeof(maps_path));
    if (!f) return 0u;

    char line[1024];
    uint32_t intrusion_mask = 0u;
    while (fgets(line, sizeof(line), f)) {
        // Check for known dynamic instrumentation frameworks mapped into process memory (zero .rodata literals)
        if (vortex_line_contains_obf(line, OBF_FRIDA_AGENT, sizeof(OBF_FRIDA_AGENT)) ||
            vortex_line_contains_obf(line, OBF_FRIDA_GADGET, sizeof(OBF_FRIDA_GADGET)) ||
            vortex_line_contains_obf(line, OBF_GUM_JS_LOOP, sizeof(OBF_GUM_JS_LOOP))) {
            intrusion_mask |= 0x01u;
        }
        if (vortex_line_contains_obf(line, OBF_LIBXPOSED, sizeof(OBF_LIBXPOSED)) ||
            vortex_line_contains_obf(line, OBF_LSPOSED, sizeof(OBF_LSPOSED)) ||
            vortex_line_contains_obf(line, OBF_SANDHOOK, sizeof(OBF_SANDHOOK)) ||
            vortex_line_contains_obf(line, OBF_PINE, sizeof(OBF_PINE)) ||
            vortex_line_contains_obf(line, OBF_SUBSTRATE, sizeof(OBF_SUBSTRATE)) ||
            vortex_line_contains_obf(line, OBF_DOBBY, sizeof(OBF_DOBBY))) {
            intrusion_mask |= 0x02u;
        }
        if (vortex_line_contains_obf(line, OBF_LINJECTOR, sizeof(OBF_LINJECTOR)) ||
            vortex_line_contains_obf(line, OBF_KILLER_APP, sizeof(OBF_KILLER_APP)) ||
            vortex_line_contains_obf(line, OBF_SIGN_KILLER, sizeof(OBF_SIGN_KILLER))) {
            intrusion_mask |= 0x04u;
        }

        // Extract mapped base.apk path and its kernel inode if present (zero plaintext .rodata strings)
        if (apk_path_out && apk_path_cap > 0 && apk_path_out[0] == '\0') {
            const char* slash = strchr(line, '/');
            if (slash && vortex_line_contains_obf(slash, OBF_DOT_APK, sizeof(OBF_DOT_APK))) {
                size_t len = strlen(slash);
                while (len > 0 && (slash[len - 1] == '\n' || slash[len - 1] == '\r' || slash[len - 1] == ' ')) {
                    --len;
                }
                if (len > 4 && len < apk_path_cap &&
                    (vortex_line_contains_obf(slash, OBF_DATA_APP, sizeof(OBF_DATA_APP)) ||
                     vortex_line_contains_obf(slash, OBF_PKG_NAME, sizeof(OBF_PKG_NAME)))) {
                    memcpy(apk_path_out, slash, len);
                    apk_path_out[len] = '\0';

                    if (apk_inode_out) {
                        unsigned long ino = 0UL;
                        const char* p = line;
                        int field = 0;
                        while (*p && p < slash && field < 4) {
                            while (*p && *p != ' ' && *p != '\t') ++p;
                            while (*p == ' ' || *p == '\t') ++p;
                            ++field;
                        }
                        if (field == 4 && p < slash) {
                            ino = strtoul(p, nullptr, 10);
                        }
                        *apk_inode_out = ino;
                    }
                }
            }
        }
    }
    fclose(f);
    return intrusion_mask;
}

// Scans /proc/self/task/<tid>/comm for stealth Frida/Gum/LInjector worker threads even when
// /proc/self/maps entries are unmapped or cloaked.
static uint32_t scan_native_proc_task_threads() {
    char task_dir_path[32];
    char slash_comm[16];
    vortex_decode_obf(task_dir_path, OBF_PROC_SELF_TASK, sizeof(OBF_PROC_SELF_TASK));
    vortex_decode_obf(slash_comm, OBF_SLASH_COMM, sizeof(OBF_SLASH_COMM));
    DIR* dir = opendir(task_dir_path);
    if (!dir) {
        vortex_secure_zero(task_dir_path, sizeof(task_dir_path));
        vortex_secure_zero(slash_comm, sizeof(slash_comm));
        return 0u;
    }

    uint32_t mask = 0u;
    struct dirent* entry;
    char comm_path[128];
    char comm_buf[64];

    while ((entry = readdir(dir)) != nullptr) {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9') continue;
        snprintf(comm_path, sizeof(comm_path), "%s/%s%s", task_dir_path, entry->d_name, slash_comm);
        FILE* cf = fopen(comm_path, "r");
        vortex_secure_zero(comm_path, sizeof(comm_path));
        if (!cf) continue;
        if (fgets(comm_buf, sizeof(comm_buf), cf)) {
            if (vortex_line_contains_obf(comm_buf, OBF_GUM_JS_LOOP, sizeof(OBF_GUM_JS_LOOP)) ||
                vortex_line_contains_obf(comm_buf, OBF_POOL_FRIDA, sizeof(OBF_POOL_FRIDA)) ||
                vortex_line_contains_obf(comm_buf, OBF_FRIDA_SHORT, sizeof(OBF_FRIDA_SHORT))) {
                mask |= 0x08u;
            }
            if (vortex_line_contains_obf(comm_buf, OBF_LINJECTOR, sizeof(OBF_LINJECTOR))) {
                mask |= 0x10u;
            }
        }
        vortex_secure_zero(comm_buf, sizeof(comm_buf));
        fclose(cf);
    }
    vortex_secure_zero(task_dir_path, sizeof(task_dir_path));
    vortex_secure_zero(slash_comm, sizeof(slash_comm));
    closedir(dir);
    return mask;
}

// Checks the first instructions of our critical native functions in `.text` for inline hook trampolines
// (e.g., Frida Gum Interceptor ARM64 `LDR X16, #8; BR X16` = 0x58000050 / 0xD61F0200, unconditional B, BRK,
// or x86_64 `JMP` = 0xE9 / 0xFF 0x25 / `INT3` = 0xCC).
static uint32_t verify_native_text_prologue_unhooked() {
    const uint8_t* fn_ptrs[6] = {
        reinterpret_cast<const uint8_t*>(&vortex_secure_zero),
        reinterpret_cast<const uint8_t*>(&vortex_aes256_gcm_crypt_and_tag),
        reinterpret_cast<const uint8_t*>(&vortex_hmac_sha256),
        reinterpret_cast<const uint8_t*>(&vortex_chacha20_block),
        reinterpret_cast<const uint8_t*>(&read_native_tracer_pid),
        reinterpret_cast<const uint8_t*>(&scan_native_proc_maps_and_find_apk)
    };
    uint32_t hook_flags = 0u;
    for (int i = 0; i < 6; ++i) {
        uintptr_t raw_addr = reinterpret_cast<uintptr_t>(fn_ptrs[i]);
        const uint8_t* code = reinterpret_cast<const uint8_t*>(raw_addr & ~static_cast<uintptr_t>(1u));
        if (!code) continue;
#if defined(__aarch64__)
        uint32_t insn0 = read_le32(code);
        uint32_t insn1 = read_le32(code + 4);
        // Frida / Dobby / ShadowHook ARM64 trampolines: LDR X16/X17 + BR X16/X17, or BRK (#0xD4200000 mask)
        if ((insn0 == 0x58000050u && insn1 == 0xD61F0200u) ||
            (insn0 == 0x58000051u && insn1 == 0xD61F0220u) ||
            ((insn0 & 0xFFE0001Fu) == 0xD4200000u)) {
            hook_flags |= (1u << i);
        }
#elif defined(__x86_64__) || defined(__i386__)
        // x86/x86_64 relative JMP (0xE9), indirect JMP (0xFF 0x25), or INT3 software breakpoint (0xCC)
        if (code[0] == 0xE9u || code[0] == 0xCCu || (code[0] == 0xFFu && code[1] == 0x25u)) {
            hook_flags |= (1u << i);
        }
#endif
    }
    return hook_flags;
}

// Verifies that opening `apk_path` via BOTH libc `fopen` AND direct Linux kernel syscall (`__NR_openat`)
// resolves to the exact same kernel inode and byte size mapped in `/proc/self/maps`
// (defeating VFS open/fopen/fstat redirection hooks like KillerApplication / NP Manager Signature Killer)
// and extracts the Central Directory CRC32 of `classes.dex`.
static uint32_t extract_apk_dex_crc32_and_vfs_check_native(
        const char* apk_path,
        unsigned long expected_maps_inode,
        uint32_t* classes_dex_crc_out
) {
    if (classes_dex_crc_out) *classes_dex_crc_out = 0u;
    if (!apk_path || apk_path[0] == '\0') return 0u;

    FILE* f = fopen(apk_path, "rb");
    if (!f) return 0u;

    uint32_t vfs_tamper_mask = 0u;
    struct stat libc_st;
    bool has_libc_stat = (fstat(fileno(f), &libc_st) == 0);

    // Direct kernel syscall openat + SYS_fstat cross-verification against libc PLT/GOT hooks
    int sys_fd = vortex_sys_openat_ro(apk_path);
    if (sys_fd >= 0) {
        struct stat sys_st;
#if defined(SYS_fstat)
        bool has_sys_stat = (syscall(SYS_fstat, sys_fd, &sys_st) == 0);
#else
        bool has_sys_stat = (fstat(sys_fd, &sys_st) == 0);
#endif
        vortex_sys_close(sys_fd);
        if (has_sys_stat && has_libc_stat) {
            if (sys_st.st_ino != libc_st.st_ino || sys_st.st_size != libc_st.st_size || sys_st.st_dev != libc_st.st_dev) {
                // libc fopen/fstat was hooked to redirect base.apk to a spoofed file!
                vfs_tamper_mask |= 0x80u;
            }
        }
        if (has_sys_stat && expected_maps_inode > 0UL && sys_st.st_ino > 0UL) {
            if (static_cast<unsigned long>(sys_st.st_ino) != expected_maps_inode) {
                vfs_tamper_mask |= 0x20u;
            }
        }
    }

    if (expected_maps_inode > 0UL && has_libc_stat && libc_st.st_ino > 0UL) {
        if (static_cast<unsigned long>(libc_st.st_ino) != expected_maps_inode) {
            // Userspace open/fopen hook redirected base.apk to a different file inode!
            vfs_tamper_mask |= 0x20u;
        }
    }

    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return vfs_tamper_mask;
    }
    long file_len = ftell(f);
    if (file_len < 54) {
        fclose(f);
        return vfs_tamper_mask;
    }

    long search_len = file_len < 65557L ? file_len : 65557L;
    uint8_t* tail = static_cast<uint8_t*>(malloc(static_cast<size_t>(search_len)));
    if (!tail) {
        fclose(f);
        return vfs_tamper_mask;
    }
    if (fseek(f, file_len - search_len, SEEK_SET) != 0 ||
        fread(tail, 1, static_cast<size_t>(search_len), f) != static_cast<size_t>(search_len)) {
        free(tail);
        fclose(f);
        return vfs_tamper_mask;
    }

    long cd_offset = -1L;
    uint32_t cd_size = 0u;
    for (long i = search_len - 22; i >= 0; --i) {
        if (read_le32(tail + i) == 0x06054b50u) {
            uint16_t comment_len = static_cast<uint16_t>(tail[i + 20] | (tail[i + 21] << 8));
            if (i + 22 + comment_len == search_len) {
                cd_size = read_le32(tail + i + 12);
                cd_offset = static_cast<long>(read_le32(tail + i + 16));
                break;
            }
        }
    }
    free(tail);

    if (cd_offset >= 0 && cd_size > 46u && cd_size <= 16u * 1024u * 1024u &&
        cd_offset + static_cast<long>(cd_size) <= file_len) {
        uint8_t* cd_buf = static_cast<uint8_t*>(malloc(cd_size));
        if (cd_buf) {
            if (fseek(f, cd_offset, SEEK_SET) == 0 &&
                fread(cd_buf, 1, cd_size, f) == cd_size) {
                size_t pos = 0;
                bool found_dex = false;
                while (pos + 46 <= cd_size) {
                    if (read_le32(cd_buf + pos) != 0x02014b50u) break;
                    uint32_t crc32 = read_le32(cd_buf + pos + 16);
                    uint32_t uncomp_size = read_le32(cd_buf + pos + 24);
                    uint16_t name_len = static_cast<uint16_t>(cd_buf[pos + 28] | (cd_buf[pos + 29] << 8));
                    uint16_t extra_len = static_cast<uint16_t>(cd_buf[pos + 30] | (cd_buf[pos + 31] << 8));
                    uint16_t comment_len = static_cast<uint16_t>(cd_buf[pos + 32] | (cd_buf[pos + 33] << 8));
                    if (pos + 46 + name_len > cd_size) break;
                    char dex_name[16];
                    vortex_decode_obf(dex_name, OBF_CLASSES_DEX, sizeof(OBF_CLASSES_DEX));
                    bool is_classes_dex = (name_len == 11 && memcmp(cd_buf + pos + 46, dex_name, 11) == 0);
                    vortex_secure_zero(dex_name, sizeof(dex_name));
                    if (is_classes_dex) {
                        found_dex = true;
                        if (classes_dex_crc_out) *classes_dex_crc_out = crc32;
                        if (crc32 == 0u || uncomp_size == 0u) {
                            vfs_tamper_mask |= 0x40u;
                        }
                        break;
                    }
                    pos += 46 + name_len + extra_len + comment_len;
                }
                if (!found_dex) {
                    vfs_tamper_mask |= 0x40u;
                }
            }
            free(cd_buf);
        }
    }
    fclose(f);
    return vfs_tamper_mask;
}

// Native C++ parser for Android APK Signing Block (v2 0x7109871a / v3 0xf05368c0) directly from disk
static bool extract_apk_signing_block_cert_sha256_native(
        const char* apk_path,
        unsigned long expected_maps_inode,
        uint8_t cert_sha256_out[32]
) {
    if (!apk_path || apk_path[0] == '\0') return false;
    FILE* f = fopen(apk_path, "rb");
    if (!f) return false;

    struct stat libc_st;
    bool has_libc_st = (fstat(fileno(f), &libc_st) == 0);
    int sys_fd = vortex_sys_openat_ro(apk_path);
    if (sys_fd >= 0) {
        struct stat sys_st;
#if defined(SYS_fstat)
        bool has_sys_st = (syscall(SYS_fstat, sys_fd, &sys_st) == 0);
#else
        bool has_sys_st = (fstat(sys_fd, &sys_st) == 0);
#endif
        vortex_sys_close(sys_fd);
        if (has_sys_st && has_libc_st &&
            (sys_st.st_ino != libc_st.st_ino || sys_st.st_size != libc_st.st_size || sys_st.st_dev != libc_st.st_dev)) {
            fclose(f);
            return false;
        }
        if (has_sys_st && expected_maps_inode > 0UL && sys_st.st_ino > 0UL &&
            static_cast<unsigned long>(sys_st.st_ino) != expected_maps_inode) {
            fclose(f);
            return false;
        }
    }

    if (expected_maps_inode > 0UL && has_libc_st && libc_st.st_ino > 0UL &&
        static_cast<unsigned long>(libc_st.st_ino) != expected_maps_inode) {
        // VFS open redirection detected: refuse fake signing block
        fclose(f);
        return false;
    }

    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return false;
    }
    long file_len = ftell(f);
    if (file_len < 54) {
        fclose(f);
        return false;
    }

    long search_len = file_len < 65557L ? file_len : 65557L;
    uint8_t* tail = static_cast<uint8_t*>(malloc(static_cast<size_t>(search_len)));
    if (!tail) {
        fclose(f);
        return false;
    }
    if (fseek(f, file_len - search_len, SEEK_SET) != 0 ||
        fread(tail, 1, static_cast<size_t>(search_len), f) != static_cast<size_t>(search_len)) {
        free(tail);
        fclose(f);
        return false;
    }

    long central_dir_offset = -1L;
    for (long i = search_len - 22; i >= 0; --i) {
        if (read_le32(tail + i) == 0x06054b50u) {
            uint16_t comment_len = static_cast<uint16_t>(tail[i + 20] | (tail[i + 21] << 8));
            if (i + 22 + comment_len == search_len) {
                central_dir_offset = static_cast<long>(read_le32(tail + i + 16));
                break;
            }
        }
    }
    free(tail);

    if (central_dir_offset < 32 || central_dir_offset >= file_len) {
        fclose(f);
        return false;
    }

    uint8_t footer[24];
    if (fseek(f, central_dir_offset - 24, SEEK_SET) != 0 || fread(footer, 1, 24, f) != 24) {
        fclose(f);
        return false;
    }

    uint64_t size_in_footer = read_le64(footer + 0);
    uint64_t magic_lo = read_le64(footer + 8);
    uint64_t magic_hi = read_le64(footer + 16);
    if (magic_lo != 0x3234206b636f6c42ULL || magic_hi != 0x20676953204b5041ULL ||
        size_in_footer < 24 || size_in_footer > 32ULL * 1024ULL * 1024ULL) {
        fclose(f);
        return false;
    }

    uint64_t total_block_size = size_in_footer + 8ULL;
    if (total_block_size > static_cast<uint64_t>(central_dir_offset)) {
        fclose(f);
        return false;
    }

    uint8_t* block = static_cast<uint8_t*>(malloc(static_cast<size_t>(total_block_size)));
    if (!block) {
        fclose(f);
        return false;
    }
    long block_start = central_dir_offset - static_cast<long>(total_block_size);
    if (fseek(f, block_start, SEEK_SET) != 0 ||
        fread(block, 1, static_cast<size_t>(total_block_size), f) != static_cast<size_t>(total_block_size)) {
        free(block);
        fclose(f);
        return false;
    }
    fclose(f);

    uint64_t size_in_header = read_le64(block);
    if (size_in_header != size_in_footer) {
        free(block);
        return false;
    }

    size_t pos = 8;
    size_t end = static_cast<size_t>(total_block_size) - 24;
    const uint8_t* chosen_scheme = nullptr;
    size_t chosen_len = 0;

    while (pos + 12 <= end) {
        uint64_t pair_len = read_le64(block + pos);
        pos += 8;
        if (pair_len < 4 || pair_len > (end - pos)) break;
        uint32_t id = read_le32(block + pos);
        const uint8_t* val_ptr = block + pos + 4;
        size_t val_len = static_cast<size_t>(pair_len - 4);
        if (id == 0xf05368c0u) { // V3
            chosen_scheme = val_ptr;
            chosen_len = val_len;
            break;
        } else if (id == 0x7109871au && !chosen_scheme) { // V2
            chosen_scheme = val_ptr;
            chosen_len = val_len;
        }
        pos += static_cast<size_t>(pair_len);
    }

    bool ok = false;
    if (chosen_scheme && chosen_len >= 20) {
        // Navigate: signers -> first_signer -> signed_data -> skip digests -> certificates -> first_cert
        auto read_slice = [&](size_t& cursor, size_t limit, const uint8_t*& slice_ptr, size_t& slice_len) -> bool {
            if (cursor + 4 > limit) return false;
            uint32_t l = read_le32(chosen_scheme + cursor);
            cursor += 4;
            if (l > limit - cursor) return false;
            slice_ptr = chosen_scheme + cursor;
            slice_len = l;
            cursor += l;
            return true;
        };
        const uint8_t *s_signers, *s_signer, *s_signed_data, *s_digests, *s_certs, *s_cert;
        size_t l_signers, l_signer, l_signed_data, l_digests, l_certs, l_cert;
        size_t c0 = 0;
        if (read_slice(c0, chosen_len, s_signers, l_signers)) {
            size_t c1 = static_cast<size_t>(s_signers - chosen_scheme);
            size_t lim1 = c1 + l_signers;
            if (read_slice(c1, lim1, s_signer, l_signer)) {
                size_t c2 = static_cast<size_t>(s_signer - chosen_scheme);
                size_t lim2 = c2 + l_signer;
                if (read_slice(c2, lim2, s_signed_data, l_signed_data)) {
                    size_t c3 = static_cast<size_t>(s_signed_data - chosen_scheme);
                    size_t lim3 = c3 + l_signed_data;
                    if (read_slice(c3, lim3, s_digests, l_digests) &&
                        read_slice(c3, lim3, s_certs, l_certs)) {
                        size_t c4 = static_cast<size_t>(s_certs - chosen_scheme);
                        size_t lim4 = c4 + l_certs;
                        if (read_slice(c4, lim4, s_cert, l_cert) && l_cert > 0) {
                            vortex_sha256_ctx sctx;
                            vortex_sha256_init(&sctx);
                            vortex_sha256_update(&sctx, s_cert, l_cert);
                            vortex_sha256_final(&sctx, cert_sha256_out);
                            ok = true;
                        }
                    }
                }
            }
        }
    }
    vortex_secure_zero(block, static_cast<size_t>(total_block_size));
    free(block);
    return ok;
}

static uint32_t compute_native_live_tamper_syndrome(int sim_tracer_pid, int sim_intrusion_mask) {
    uint32_t live_tracer = (sim_tracer_pid >= 0)
            ? static_cast<uint32_t>(sim_tracer_pid)
            : read_native_tracer_pid();
    char mapped_apk[512];
    unsigned long mapped_ino = 0UL;
    uint32_t live_maps = scan_native_proc_maps_and_find_apk(mapped_apk, sizeof(mapped_apk), &mapped_ino);
    uint32_t live_tasks = scan_native_proc_task_threads();
    uint32_t vfs_mask = 0u;
    if (mapped_apk[0] != '\0' && mapped_ino > 0UL) {
        uint32_t dummy_crc = 0u;
        vfs_mask = extract_apk_dex_crc32_and_vfs_check_native(mapped_apk, mapped_ino, &dummy_crc);
    }
    uint32_t live_intrusion = (sim_intrusion_mask >= 0)
            ? static_cast<uint32_t>(sim_intrusion_mask)
            : (live_maps | live_tasks | vfs_mask);
    uint32_t live_text_hook = verify_native_text_prologue_unhooked();
    return live_tracer ^ (live_intrusion << 16) ^ (live_text_hook << 24);
}

// ============================================================================
// 6. JNI Exports for VortexNativeBridge
// ============================================================================

extern "C"
JNIEXPORT jboolean JNICALL
Java_com_github_vortexvpn_service_sharing_VortexNativeBridge_nativeIsLoadedAndVerified(
        JNIEnv* /* env */,
        jclass /* clazz */
) {
    return JNI_TRUE;
}

extern "C"
JNIEXPORT jlong JNICALL
Java_com_github_vortexvpn_service_sharing_VortexNativeBridge_nativeGetCompiledBuildTimestampMs(
        JNIEnv* /* env */,
        jclass /* clazz */
) {
    return static_cast<jlong>(VORTEX_BUILD_TIMESTAMP_MS);
}

static inline uint8_t rotl8(uint8_t x, int r) {
    r &= 7;
    return (r == 0) ? x : static_cast<uint8_t>((x << r) | (x >> (8 - r)));
}

static inline uint8_t rotr8(uint8_t x, int r) {
    r &= 7;
    return (r == 0) ? x : static_cast<uint8_t>((x >> r) | (x << (8 - r)));
}

static void vortex_compute_whitebox_arx_32(uint8_t out[32], uint32_t extra_syndrome = 0u) {
    uint32_t live_syndrome = compute_native_live_tamper_syndrome(-1, -1) ^ extra_syndrome;
    uint8_t unmasked_build_secret[32];
    vortex_unmask_domain_key_32(
            VORTEX_MASKED_BUILD_SECRET_DIGEST,
            VORTEX_TAG_BUILD_SECRET_DIGEST,
            live_syndrome,
            unmasked_build_secret
    );
    for (int i = 0; i < 8; i++) {
        uint32_t a = VORTEX_POLYMORPHIC_ARX_A[i];
        uint32_t b = VORTEX_POLYMORPHIC_ARX_B[7 - i];
        uint32_t mba = vortex_mba_combine(a, b, static_cast<uint32_t>(i));
        uint32_t mixed = rotl32(a ^ mba, (i * 5) + 3)
                       + rotr32(b ^ mba, (i * 3) + 1);
        uint8_t b0 = VORTEX_POLYMORPHIC_SBOX[(mixed >> 24) & 0xFFu];
        uint8_t b1 = VORTEX_POLYMORPHIC_SBOX[(mixed >> 16) & 0xFFu];
        uint8_t b2 = VORTEX_POLYMORPHIC_SBOX[(mixed >> 8) & 0xFFu];
        uint8_t b3 = VORTEX_POLYMORPHIC_SBOX[mixed & 0xFFu];
        out[i * 4 + 0] = b0 ^ unmasked_build_secret[i * 4 + 0];
        out[i * 4 + 1] = b1 ^ unmasked_build_secret[i * 4 + 1];
        out[i * 4 + 2] = b2 ^ unmasked_build_secret[i * 4 + 2];
        out[i * 4 + 3] = b3 ^ unmasked_build_secret[i * 4 + 3];
    }
    vortex_secure_zero(unmasked_build_secret, sizeof(unmasked_build_secret));
}

// 4-Way Non-Linear Split-Key White-Box Memory Masking:
// Splits a 32-byte key into 4 disjoint 32-byte shares (128 bytes total) using ChaCha20 keystream
// whitening + Polymorphic S-Box bijection + bit rotation so the raw 32-byte key never persists in RAM.
static void vortex_split_key_4way(const uint8_t key32[32], const uint8_t maskNonce12[12], uint8_t outShares128[128]) {
    uint8_t wb_key[32];
    uint8_t chacha_stream0[64];
    uint8_t chacha_stream1[64];
    vortex_compute_whitebox_arx_32(wb_key);
    vortex_chacha20_block(wb_key, 1u, maskNonce12, chacha_stream0);
    vortex_chacha20_block(wb_key, 2u, maskNonce12, chacha_stream1);

    uint8_t* s0 = outShares128;
    uint8_t* s1 = outShares128 + 32;
    uint8_t* s2 = outShares128 + 64;
    uint8_t* s3 = outShares128 + 96;

    memcpy(s0, chacha_stream0, 32);
    memcpy(s1, chacha_stream0 + 32, 32);
    memcpy(s2, chacha_stream1, 32);

    for (int i = 0; i < 32; ++i) {
        int shift = (i % 7) + 1;
        uint8_t masked_inner = static_cast<uint8_t>(key32[i] ^ s0[i] ^ chacha_stream1[32 + i]);
        uint8_t sbox_val = VORTEX_POLYMORPHIC_SBOX[masked_inner];
        s3[i] = static_cast<uint8_t>(rotl8(sbox_val, shift) ^ s1[i] ^ rotl8(s2[i], shift));
    }

    vortex_secure_zero(wb_key, sizeof(wb_key));
    vortex_secure_zero(chacha_stream0, sizeof(chacha_stream0));
    vortex_secure_zero(chacha_stream1, sizeof(chacha_stream1));
}

static void vortex_reconstruct_key_4way(const uint8_t shares128[128], const uint8_t maskNonce12[12], uint8_t outKey32[32]) {
    uint8_t wb_key[32];
    uint8_t chacha_stream1[64];
    vortex_compute_whitebox_arx_32(wb_key);
    vortex_chacha20_block(wb_key, 2u, maskNonce12, chacha_stream1);

    const uint8_t* s0 = shares128;
    const uint8_t* s1 = shares128 + 32;
    const uint8_t* s2 = shares128 + 64;
    const uint8_t* s3 = shares128 + 96;

    for (int i = 0; i < 32; ++i) {
        int shift = (i % 7) + 1;
        uint8_t unmixed = static_cast<uint8_t>(s3[i] ^ s1[i] ^ rotl8(s2[i], shift));
        uint8_t sbox_val = rotr8(unmixed, shift);
        uint8_t masked_inner = VORTEX_POLYMORPHIC_INV_SBOX[sbox_val];
        outKey32[i] = static_cast<uint8_t>(masked_inner ^ s0[i] ^ chacha_stream1[32 + i]);
    }

    vortex_secure_zero(wb_key, sizeof(wb_key));
    vortex_secure_zero(chacha_stream1, sizeof(chacha_stream1));
}

// Triple-Layer Dual-Cipher Cascade AEAD (Vortex Shield V5):
// Pass 1: ChaCha20 (RFC 8439) 20-round stream cipher + Build-Secret Polymorphic S-Box + dynamic rotation.
// Pass 2: NIST SP 800-38D AES-256-GCM authenticated encryption (14-round AES-256 + GF(2^128) GHASH).
// Pass 3: Stealth Ciphertext & 128-bit GMAC Tag Cloaking (ChaCha20 block + Polymorphic S-Box whitening)
//         so the output has zero structural or statistical fingerprint of AES-GCM.
static const uint8_t OBF_LBL_CASCADE_CHACHA[] = {
    VBO('V'),VBO('T'),VBO('X'),VBO('5'),VBO('-'),VBO('C'),VBO('A'),VBO('S'),VBO('C'),VBO('A'),VBO('D'),VBO('E'),VBO('-'),VBO('C'),VBO('H'),VBO('A'),VBO('C'),VBO('H'),VBO('A'),VBO('2'),VBO('0'),VBO('-'),VBO('I'),VBO('N'),VBO('N'),VBO('E'),VBO('R'),VBO('|')
};
static const uint8_t OBF_LBL_CASCADE_AESGCM[] = {
    VBO('V'),VBO('T'),VBO('X'),VBO('5'),VBO('-'),VBO('C'),VBO('A'),VBO('S'),VBO('C'),VBO('A'),VBO('D'),VBO('E'),VBO('-'),VBO('A'),VBO('E'),VBO('S'),VBO('2'),VBO('5'),VBO('6'),VBO('-'),VBO('G'),VBO('C'),VBO('M'),VBO('|')
};
static const uint8_t OBF_LBL_CASCADE_CLOAK[] = {
    VBO('V'),VBO('T'),VBO('X'),VBO('5'),VBO('-'),VBO('C'),VBO('A'),VBO('S'),VBO('C'),VBO('A'),VBO('D'),VBO('E'),VBO('-'),VBO('S'),VBO('T'),VBO('E'),VBO('A'),VBO('L'),VBO('T'),VBO('H'),VBO('-'),VBO('C'),VBO('L'),VBO('O'),VBO('A'),VBO('K'),VBO('|')
};
static const uint8_t OBF_LBL_ENV_STREAM[] = {
    VBO('V'),VBO('T'),VBO('X'),VBO('5'),VBO('-'),VBO('E'),VBO('N'),VBO('V'),VBO('E'),VBO('L'),VBO('O'),VBO('P'),VBO('E'),VBO('-'),VBO('C'),VBO('L'),VBO('O'),VBO('A'),VBO('K'),VBO('-'),VBO('S'),VBO('T'),VBO('R'),VBO('E'),VBO('A'),VBO('M'),VBO('|')
};
static const uint8_t OBF_LBL_ENV_MAC[] = {
    VBO('V'),VBO('T'),VBO('X'),VBO('5'),VBO('-'),VBO('E'),VBO('N'),VBO('V'),VBO('E'),VBO('L'),VBO('O'),VBO('P'),VBO('E'),VBO('-'),VBO('C'),VBO('L'),VBO('O'),VBO('A'),VBO('K'),VBO('-'),VBO('M'),VBO('A'),VBO('C'),VBO('|')
};

// 12-Round Data-Dependent White-Box Feistel-ARX-MBA Key Schedule Sponge:
// Defeats static mid-state extraction (like V4_IPAD_STATE/V4_OPAD_STATE in HttpCustomAllversion.py)
// by mixing the 256-bit state across 12 rounds of non-linear MBA, build-specific 256-byte S-Box
// lookups, data-dependent rotations, and Davies-Meyer feed-forward.
static void vortex_whitebox_feistel_sponge_32(
        const uint8_t input32[32],
        const uint8_t* context_bytes,
        size_t context_len,
        uint32_t domain_tag,
        uint32_t syndrome,
        uint8_t out32[32]
) {
    const uint8_t* masked_table = VORTEX_MASKED_BUILD_SECRET_DIGEST;
    switch (domain_tag) {
        case VORTEX_TAG_INNER_STREAM_KEY:
            masked_table = VORTEX_MASKED_DOMAIN_INNER_STREAM_KEY;
            break;
        case VORTEX_TAG_OUTER_AEAD_KEY:
            masked_table = VORTEX_MASKED_DOMAIN_OUTER_AEAD_KEY;
            break;
        case VORTEX_TAG_APK_BINDING_KEY:
            masked_table = VORTEX_MASKED_DOMAIN_APK_BINDING_KEY;
            break;
        case VORTEX_TAG_FILE_CONTEXT_KEY:
            masked_table = VORTEX_MASKED_DOMAIN_FILE_CONTEXT_KEY;
            break;
        case VORTEX_TAG_CONFIG_CONTEXT_KEY:
            masked_table = VORTEX_MASKED_DOMAIN_CONFIG_CONTEXT_KEY;
            break;
        default:
            domain_tag = VORTEX_TAG_BUILD_SECRET_DIGEST;
            masked_table = VORTEX_MASKED_BUILD_SECRET_DIGEST;
            break;
    }

    uint8_t domain_key[32];
    uint8_t ctx_digest[32];
    vortex_unmask_domain_key_32(masked_table, domain_tag, syndrome, domain_key);
    vortex_hmac_sha256(input32, 32, context_bytes, context_len, ctx_digest);

    uint32_t st[8];
    for (int w = 0; w < 8; ++w) {
        st[w] = read_be32(input32 + w * 4)
              ^ read_be32(domain_key + w * 4)
              ^ read_be32(ctx_digest + (7 - w) * 4);
    }

    for (uint32_t round = 0u; round < 12u; ++round) {
        for (uint32_t i = 0u; i < 4u; ++i) {
            uint32_t r_word = st[i + 4u];
            uint32_t arx_w = (round + i) & 7u;
            uint32_t poison = vortex_branchless_poison_mix32(syndrome, arx_w, domain_tag ^ round);
            uint32_t ka = (VORTEX_POLYMORPHIC_ARX_A[arx_w] ^ (domain_tag * 0x045D9F3Bu)) ^ poison;
            uint32_t kb = (VORTEX_POLYMORPHIC_ARX_B[7u - arx_w] + (round * 0x119DE1F3u)) ^ rotl32(poison, 13);
            uint32_t mba = vortex_mba_combine(r_word ^ ka, kb, (round << 3u) ^ i ^ (domain_tag << 5u));

            uint32_t sb0 = static_cast<uint32_t>(VORTEX_POLYMORPHIC_SBOX[(mba >> 24) & 0xFFu]);
            uint32_t sb1 = static_cast<uint32_t>(VORTEX_POLYMORPHIC_SBOX[(mba >> 16) & 0xFFu]);
            uint32_t sb2 = static_cast<uint32_t>(VORTEX_POLYMORPHIC_SBOX[(mba >> 8) & 0xFFu]);
            uint32_t sb3 = static_cast<uint32_t>(VORTEX_POLYMORPHIC_SBOX[mba & 0xFFu]);
            uint32_t sbox_word = (sb0 << 24) | (sb1 << 16) | (sb2 << 8) | sb3;

            int data_rot = static_cast<int>(((r_word >> 27) ^ (mba >> 19) ^ round ^ i) & 31u);
            if (data_rot == 0) data_rot = 17;

            uint32_t f_out = rotl32(sbox_word + mba, data_rot) ^ VORTEX_POLYMORPHIC_MBA_CONSTANTS[arx_w];
            uint32_t new_r = st[i] ^ f_out;
            uint32_t new_l = rotl32(r_word, static_cast<int>(((i * 7u) + round + 3u) & 31u)) + (f_out ^ ka);
            st[i] = new_l;
            st[i + 4u] = new_r;
        }
        uint32_t tmp = st[0];
        st[0] = st[1];
        st[1] = st[2];
        st[2] = st[3];
        st[3] = tmp;
    }

    // Davies-Meyer feed-forward + non-linear S-Box output whitening
    for (int w = 0; w < 8; ++w) {
        uint32_t feed = st[w]
                      ^ read_be32(input32 + w * 4)
                      ^ read_be32(domain_key + ((w + 3) & 7) * 4);
        out32[w * 4 + 0] = static_cast<uint8_t>(VORTEX_POLYMORPHIC_SBOX[(feed >> 24) & 0xFFu] ^ ctx_digest[w * 4 + 0]);
        out32[w * 4 + 1] = static_cast<uint8_t>(VORTEX_POLYMORPHIC_SBOX[(feed >> 16) & 0xFFu] ^ ctx_digest[w * 4 + 1]);
        out32[w * 4 + 2] = static_cast<uint8_t>(VORTEX_POLYMORPHIC_SBOX[(feed >> 8) & 0xFFu] ^ ctx_digest[w * 4 + 2]);
        out32[w * 4 + 3] = static_cast<uint8_t>(VORTEX_POLYMORPHIC_SBOX[feed & 0xFFu] ^ ctx_digest[w * 4 + 3]);
    }

    vortex_secure_zero(st, sizeof(st));
    vortex_secure_zero(domain_key, sizeof(domain_key));
    vortex_secure_zero(ctx_digest, sizeof(ctx_digest));
}

static void derive_cascade_subkey_obf(
        const uint8_t master32[32],
        const uint8_t* obfLabel,
        size_t labelLen,
        const uint8_t iv12[12],
        uint8_t outSubkey32[32]
) {
    uint8_t wb_arx[32];
    uint8_t pre_feistel[32];
    vortex_compute_whitebox_arx_32(wb_arx);
    char label_buf[64];
    if (labelLen > 48) labelLen = 48;
    vortex_decode_obf(label_buf, obfLabel, labelLen);
    uint8_t msg[96];
    size_t pos = 0;
    memcpy(msg + pos, label_buf, labelLen);
    pos += labelLen;
    memcpy(msg + pos, iv12, 12);
    pos += 12;
    memcpy(msg + pos, wb_arx, 32);
    pos += 32;
    vortex_hmac_sha256(master32, 32, msg, pos, pre_feistel);
    vortex_whitebox_feistel_sponge_32(
            pre_feistel,
            msg,
            pos,
            VORTEX_TAG_OUTER_AEAD_KEY,
            0u,
            outSubkey32
    );
    vortex_secure_zero(pre_feistel, sizeof(pre_feistel));
    vortex_secure_zero(label_buf, sizeof(label_buf));
    vortex_secure_zero(wb_arx, sizeof(wb_arx));
    vortex_secure_zero(msg, sizeof(msg));
}

static void apply_chacha20_polymorphic_layer(
        const uint8_t subkey32[32],
        const uint8_t iv12[12],
        uint32_t initialCounter,
        const uint8_t* in,
        uint8_t* out,
        size_t len,
        bool encrypt
) {
    uint8_t block[64];
    uint32_t ctr = initialCounter;
    size_t offset = 0;
    int base_rot = ((subkey32[0] ^ iv12[0]) % 7) + 1;

    while (offset < len) {
        vortex_chacha20_block(subkey32, ctr++, iv12, block);
        size_t chunk = (len - offset < 64) ? (len - offset) : 64;
        for (size_t i = 0; i < chunk; ++i) {
            size_t idx = offset + i;
            int rot = ((base_rot + static_cast<int>(idx & 3u)) % 7) + 1;
            uint8_t ks = block[i];
            if (encrypt) {
                uint8_t s = VORTEX_POLYMORPHIC_SBOX[in[idx]];
                out[idx] = static_cast<uint8_t>(rotl8(s, rot) ^ ks);
            } else {
                uint8_t r = static_cast<uint8_t>(in[idx] ^ ks);
                uint8_t s = rotr8(r, rot);
                out[idx] = VORTEX_POLYMORPHIC_INV_SBOX[s];
            }
        }
        offset += chunk;
    }
    vortex_secure_zero(block, sizeof(block));
}

static void vortex_dual_cascade_aead_seal(
        const uint8_t key32[32],
        const uint8_t iv12[12],
        const uint8_t* aad, size_t aad_len,
        const uint8_t* pt, size_t pt_len,
        uint8_t* out_ct_with_tag // length = pt_len + 16
) {
    uint8_t k_chacha_inner[32];
    uint8_t k_aes_gcm[32];
    uint8_t k_stealth_cloak[32];
    derive_cascade_subkey_obf(key32, OBF_LBL_CASCADE_CHACHA, sizeof(OBF_LBL_CASCADE_CHACHA), iv12, k_chacha_inner);
    derive_cascade_subkey_obf(key32, OBF_LBL_CASCADE_AESGCM, sizeof(OBF_LBL_CASCADE_AESGCM), iv12, k_aes_gcm);
    derive_cascade_subkey_obf(key32, OBF_LBL_CASCADE_CLOAK, sizeof(OBF_LBL_CASCADE_CLOAK), iv12, k_stealth_cloak);

    uint8_t* stage1 = static_cast<uint8_t*>(malloc(pt_len > 0 ? pt_len : 1));
    uint8_t* stage2 = static_cast<uint8_t*>(malloc(pt_len + 16));
    if (stage1 && stage2) {
        // Pass 1: Inner ChaCha20 + Polymorphic S-Box stream transform
        if (pt_len > 0) {
            apply_chacha20_polymorphic_layer(k_chacha_inner, iv12, 1u, pt, stage1, pt_len, true);
        }
        // Pass 2: Authenticated AES-256-GCM over Pass 1 output + AAD
        uint8_t gcm_tag[16];
        vortex_aes256_gcm_crypt_and_tag(
                k_aes_gcm, iv12,
                aad, aad_len,
                stage1, pt_len,
                stage2, gcm_tag,
                true
        );
        memcpy(stage2 + pt_len, gcm_tag, 16);
        vortex_secure_zero(gcm_tag, sizeof(gcm_tag));

        // Pass 3: Stealth Cloaking over both Ciphertext and 128-bit GCM Tag
        apply_chacha20_polymorphic_layer(k_stealth_cloak, iv12, 0x56545835u, stage2, out_ct_with_tag, pt_len + 16, true);
    }

    if (stage1) { vortex_secure_zero(stage1, pt_len); free(stage1); }
    if (stage2) { vortex_secure_zero(stage2, pt_len + 16); free(stage2); }
    vortex_secure_zero(k_chacha_inner, sizeof(k_chacha_inner));
    vortex_secure_zero(k_aes_gcm, sizeof(k_aes_gcm));
    vortex_secure_zero(k_stealth_cloak, sizeof(k_stealth_cloak));
}

static bool vortex_dual_cascade_aead_open(
        const uint8_t key32[32],
        const uint8_t iv12[12],
        const uint8_t* aad, size_t aad_len,
        const uint8_t* ct_with_tag, size_t total_len,
        uint8_t* out_pt // length = total_len - 16
) {
    if (total_len < 16) return false;
    size_t ct_len = total_len - 16;

    uint8_t k_chacha_inner[32];
    uint8_t k_aes_gcm[32];
    uint8_t k_stealth_cloak[32];
    derive_cascade_subkey_obf(key32, OBF_LBL_CASCADE_CHACHA, sizeof(OBF_LBL_CASCADE_CHACHA), iv12, k_chacha_inner);
    derive_cascade_subkey_obf(key32, OBF_LBL_CASCADE_AESGCM, sizeof(OBF_LBL_CASCADE_AESGCM), iv12, k_aes_gcm);
    derive_cascade_subkey_obf(key32, OBF_LBL_CASCADE_CLOAK, sizeof(OBF_LBL_CASCADE_CLOAK), iv12, k_stealth_cloak);

    uint8_t* uncloaked_ct_tag = static_cast<uint8_t*>(malloc(total_len));
    uint8_t* stage1 = static_cast<uint8_t*>(malloc(ct_len > 0 ? ct_len : 1));
    bool auth_ok = false;

    if (uncloaked_ct_tag && stage1) {
        // Reverse Pass 3: Uncloak Stealth Ciphertext & 128-bit GCM Tag
        apply_chacha20_polymorphic_layer(k_stealth_cloak, iv12, 0x56545835u, ct_with_tag, uncloaked_ct_tag, total_len, false);

        // Reverse Pass 2: Constant-time AES-256-GCM verification & decryption
        uint8_t computed_tag[16];
        vortex_aes256_gcm_crypt_and_tag(
                k_aes_gcm, iv12,
                aad, aad_len,
                uncloaked_ct_tag, ct_len,
                stage1, computed_tag,
                false
        );

        int tag_diff = vortex_ct_memcmp(computed_tag, uncloaked_ct_tag + ct_len, 16);
        vortex_secure_zero(computed_tag, sizeof(computed_tag));

        if (tag_diff == 0) {
            auth_ok = true;
            // Reverse Pass 1: Reverse ChaCha20 + Polymorphic Inverse S-Box
            if (ct_len > 0) {
                apply_chacha20_polymorphic_layer(k_chacha_inner, iv12, 1u, stage1, out_pt, ct_len, false);
            }
        }
    }

    if (uncloaked_ct_tag) { vortex_secure_zero(uncloaked_ct_tag, total_len); free(uncloaked_ct_tag); }
    if (stage1) { vortex_secure_zero(stage1, ct_len); free(stage1); }
    vortex_secure_zero(k_chacha_inner, sizeof(k_chacha_inner));
    vortex_secure_zero(k_aes_gcm, sizeof(k_aes_gcm));
    vortex_secure_zero(k_stealth_cloak, sizeof(k_stealth_cloak));
    return auth_ok;
}

extern "C"
JNIEXPORT jboolean JNICALL
Java_com_github_vortexvpn_service_sharing_VortexNativeBridge_nativeFillWhiteBoxArxRaw(
        JNIEnv* env,
        jclass /* clazz */,
        jobject directBuffer32
) {
    if (directBuffer32 == nullptr) return JNI_FALSE;
    uint8_t* out = reinterpret_cast<uint8_t*>(env->GetDirectBufferAddress(directBuffer32));
    jlong cap = env->GetDirectBufferCapacity(directBuffer32);
    if (out == nullptr || cap < 32) return JNI_FALSE;

    vortex_compute_whitebox_arx_32(out);
    return JNI_TRUE;
}

extern "C"
JNIEXPORT void JNICALL
Java_com_github_vortexvpn_service_sharing_VortexNativeBridge_nativeZeroizeDirectBuffer(
        JNIEnv* env,
        jclass /* clazz */,
        jobject directBuffer
) {
    if (directBuffer == nullptr) return;
    void* addr = env->GetDirectBufferAddress(directBuffer);
    jlong cap = env->GetDirectBufferCapacity(directBuffer);
    if (addr != nullptr && cap > 0) {
        vortex_secure_zero(addr, static_cast<size_t>(cap));
    }
}

extern "C"
JNIEXPORT void JNICALL
Java_com_github_vortexvpn_service_sharing_VortexNativeBridge_nativeZeroizeByteArray(
        JNIEnv* env,
        jclass /* clazz */,
        jbyteArray array
) {
    if (array == nullptr) return;
    jsize len = env->GetArrayLength(array);
    if (len <= 0) return;
    jbyte* elems = env->GetByteArrayElements(array, nullptr);
    if (elems != nullptr) {
        vortex_secure_zero(elems, static_cast<size_t>(len));
        env->ReleaseByteArrayElements(array, elems, 0);
    }
}

extern "C"
JNIEXPORT jbyteArray JNICALL
Java_com_github_vortexvpn_service_sharing_VortexNativeBridge_nativeExtractApkSigningBlockDigest(
        JNIEnv* env,
        jclass /* clazz */,
        jstring explicitApkPath
) {
    char apk_path[512];
    apk_path[0] = '\0';
    unsigned long expected_inode = 0UL;
    if (explicitApkPath != nullptr) {
        const char* utf = env->GetStringUTFChars(explicitApkPath, nullptr);
        if (utf) {
            strncpy(apk_path, utf, sizeof(apk_path) - 1);
            apk_path[sizeof(apk_path) - 1] = '\0';
            env->ReleaseStringUTFChars(explicitApkPath, utf);
        }
    }
    if (apk_path[0] == '\0') {
        scan_native_proc_maps_and_find_apk(apk_path, sizeof(apk_path), &expected_inode);
    }
    if (apk_path[0] == '\0') {
        return nullptr;
    }

    uint8_t digest[32];
    if (!extract_apk_signing_block_cert_sha256_native(apk_path, expected_inode, digest)) {
        return nullptr;
    }
    jbyteArray res = env->NewByteArray(32);
    if (res) {
        env->SetByteArrayRegion(res, 0, 32, reinterpret_cast<const jbyte*>(digest));
    }
    vortex_secure_zero(digest, sizeof(digest));
    return res;
}

extern "C"
JNIEXPORT jlong JNICALL
Java_com_github_vortexvpn_service_sharing_VortexNativeBridge_nativeExtractApkDexCrcAndVfsCheck(
        JNIEnv* env,
        jclass /* clazz */,
        jstring explicitApkPath
) {
    char apk_path[512];
    apk_path[0] = '\0';
    unsigned long expected_inode = 0UL;
    char maps_apk[512];
    maps_apk[0] = '\0';
    scan_native_proc_maps_and_find_apk(maps_apk, sizeof(maps_apk), &expected_inode);

    if (explicitApkPath != nullptr) {
        const char* utf = env->GetStringUTFChars(explicitApkPath, nullptr);
        if (utf) {
            strncpy(apk_path, utf, sizeof(apk_path) - 1);
            apk_path[sizeof(apk_path) - 1] = '\0';
            env->ReleaseStringUTFChars(explicitApkPath, utf);
        }
        // Only enforce maps inode match if explicitApkPath matches the mapped base.apk path
        if (maps_apk[0] == '\0' || strcmp(apk_path, maps_apk) != 0) {
            expected_inode = 0UL;
        }
    } else if (maps_apk[0] != '\0') {
        strncpy(apk_path, maps_apk, sizeof(apk_path) - 1);
        apk_path[sizeof(apk_path) - 1] = '\0';
    }

    if (apk_path[0] == '\0') {
        return 0LL;
    }

    uint32_t dex_crc = 0u;
    uint32_t vfs_mask = extract_apk_dex_crc32_and_vfs_check_native(apk_path, expected_inode, &dex_crc);
    uint64_t packed = (static_cast<uint64_t>(vfs_mask) << 32) | static_cast<uint64_t>(dex_crc);
    return static_cast<jlong>(packed);
}

extern "C"
JNIEXPORT jbyteArray JNICALL
Java_com_github_vortexvpn_service_sharing_VortexNativeBridge_nativeUnmaskDomainKey(
        JNIEnv* env,
        jclass /* clazz */,
        jint domainTag,
        jint simTracerPid,
        jint simIntrusionMask
) {
    const uint8_t* masked_table = nullptr;
    uint32_t tag = static_cast<uint32_t>(domainTag);
    switch (tag) {
        case VORTEX_TAG_BUILD_SECRET_DIGEST:
            masked_table = VORTEX_MASKED_BUILD_SECRET_DIGEST;
            break;
        case VORTEX_TAG_INNER_STREAM_KEY:
            masked_table = VORTEX_MASKED_DOMAIN_INNER_STREAM_KEY;
            break;
        case VORTEX_TAG_OUTER_AEAD_KEY:
            masked_table = VORTEX_MASKED_DOMAIN_OUTER_AEAD_KEY;
            break;
        case VORTEX_TAG_APK_BINDING_KEY:
            masked_table = VORTEX_MASKED_DOMAIN_APK_BINDING_KEY;
            break;
        case VORTEX_TAG_FILE_CONTEXT_KEY:
            masked_table = VORTEX_MASKED_DOMAIN_FILE_CONTEXT_KEY;
            break;
        case VORTEX_TAG_CONFIG_CONTEXT_KEY:
            masked_table = VORTEX_MASKED_DOMAIN_CONFIG_CONTEXT_KEY;
            break;
        default:
            return nullptr;
    }

    uint32_t syndrome = compute_native_live_tamper_syndrome(simTracerPid, simIntrusionMask);
    uint8_t unmasked[32];
    vortex_unmask_domain_key_32(masked_table, tag, syndrome, unmasked);

    jbyteArray ret = env->NewByteArray(32);
    if (ret) {
        env->SetByteArrayRegion(ret, 0, 32, reinterpret_cast<const jbyte*>(unmasked));
    }
    vortex_secure_zero(unmasked, sizeof(unmasked));
    return ret;
}

/**
 * Computes the 32-byte Entangled Runtime Integrity & Polymorphic Build-Secret Key.
 */
extern "C"
JNIEXPORT jbyteArray JNICALL
Java_com_github_vortexvpn_service_sharing_VortexNativeBridge_nativeComputeEntangledIntegrityKey(
        JNIEnv* env,
        jclass /* clazz */,
        jbyteArray apkDualPathDigest,
        jint simTracerPid,
        jint simIntrusionMask,
        jbyteArray simBuildSeedOverride
) {
    uint8_t apk_digest[32] = {0};
    if (apkDualPathDigest != nullptr && env->GetArrayLength(apkDualPathDigest) >= 32) {
        env->GetByteArrayRegion(apkDualPathDigest, 0, 32, reinterpret_cast<jbyte*>(apk_digest));
    }

    uint32_t live_tracer = (simTracerPid >= 0)
            ? static_cast<uint32_t>(simTracerPid)
            : read_native_tracer_pid();
    char mapped_apk[512];
    unsigned long mapped_ino = 0UL;
    uint32_t live_maps = scan_native_proc_maps_and_find_apk(mapped_apk, sizeof(mapped_apk), &mapped_ino);
    uint32_t live_tasks = scan_native_proc_task_threads();
    uint32_t vfs_mask = 0u;
    if (mapped_apk[0] != '\0' && mapped_ino > 0UL) {
        uint32_t dummy_crc = 0u;
        vfs_mask = extract_apk_dex_crc32_and_vfs_check_native(mapped_apk, mapped_ino, &dummy_crc);
    }
    uint32_t live_intrusion = (simIntrusionMask >= 0)
            ? static_cast<uint32_t>(simIntrusionMask)
            : (live_maps | live_tasks | vfs_mask);
    uint32_t live_text_hook = verify_native_text_prologue_unhooked();
    uint32_t syndrome = live_tracer ^ (live_intrusion << 16) ^ (live_text_hook << 24);

    uint8_t build_seed[32];
    vortex_unmask_domain_key_32(
            VORTEX_MASKED_BUILD_SECRET_DIGEST,
            VORTEX_TAG_BUILD_SECRET_DIGEST,
            syndrome,
            build_seed
    );
    if (simBuildSeedOverride != nullptr && env->GetArrayLength(simBuildSeedOverride) >= 32) {
        env->GetByteArrayRegion(simBuildSeedOverride, 0, 32, reinterpret_cast<jbyte*>(build_seed));
    }

    uint32_t telemetry_word = vortex_mba_combine(
            syndrome,
            0x56545834u, // "VTX4"
            0u
    );

    uint8_t state_buf[72];
    memcpy(state_buf, build_seed, 32);
    memcpy(state_buf + 32, apk_digest, 32);
    write_be32(state_buf + 64, telemetry_word);
    write_be32(state_buf + 68, live_tracer | (live_intrusion << 8) | (live_text_hook << 16));

    uint8_t out_key[32];
    vortex_hmac_sha256(build_seed, 32, state_buf, sizeof(state_buf), out_key);

    jbyteArray ret = env->NewByteArray(32);
    if (ret) {
        env->SetByteArrayRegion(ret, 0, 32, reinterpret_cast<const jbyte*>(out_key));
    }
    vortex_secure_zero(apk_digest, sizeof(apk_digest));
    vortex_secure_zero(build_seed, sizeof(build_seed));
    vortex_secure_zero(state_buf, sizeof(state_buf));
    vortex_secure_zero(out_key, sizeof(out_key));
    return ret;
}

/**
 * Splits a 32-byte key into 4 non-linear White-Box shares (128 bytes) and immediately wipes
 * the input `key32Arr` in-place so the contiguous key never remains in JVM/native heap memory.
 */
extern "C"
JNIEXPORT jbyteArray JNICALL
Java_com_github_vortexvpn_service_sharing_VortexNativeBridge_nativeSplitKey4WayAndWipe(
        JNIEnv* env,
        jclass /* clazz */,
        jbyteArray key32Arr,
        jbyteArray maskNonce12Arr
) {
    if (!key32Arr || !maskNonce12Arr) return nullptr;
    if (env->GetArrayLength(key32Arr) != 32 || env->GetArrayLength(maskNonce12Arr) != 12) return nullptr;

    uint8_t key[32];
    uint8_t nonce[12];
    uint8_t shares[128];
    env->GetByteArrayRegion(key32Arr, 0, 32, reinterpret_cast<jbyte*>(key));
    env->GetByteArrayRegion(maskNonce12Arr, 0, 12, reinterpret_cast<jbyte*>(nonce));

    // Immediately wipe the caller's contiguous 32-byte key array in-place
    jbyte* caller_elems = env->GetByteArrayElements(key32Arr, nullptr);
    if (caller_elems) {
        vortex_secure_zero(caller_elems, 32);
        env->ReleaseByteArrayElements(key32Arr, caller_elems, 0);
    }

    vortex_split_key_4way(key, nonce, shares);

    jbyteArray result = env->NewByteArray(128);
    if (result) {
        env->SetByteArrayRegion(result, 0, 128, reinterpret_cast<const jbyte*>(shares));
    }
    vortex_secure_zero(key, sizeof(key));
    vortex_secure_zero(nonce, sizeof(nonce));
    vortex_secure_zero(shares, sizeof(shares));
    return result;
}

/**
 * Reconstructs a 32-byte key from 4 non-linear White-Box shares (128 bytes) for verification/testing.
 */
extern "C"
JNIEXPORT jbyteArray JNICALL
Java_com_github_vortexvpn_service_sharing_VortexNativeBridge_nativeReconstructKey4Way(
        JNIEnv* env,
        jclass /* clazz */,
        jbyteArray shares128Arr,
        jbyteArray maskNonce12Arr
) {
    if (!shares128Arr || !maskNonce12Arr) return nullptr;
    if (env->GetArrayLength(shares128Arr) != 128 || env->GetArrayLength(maskNonce12Arr) != 12) return nullptr;

    uint8_t shares[128];
    uint8_t nonce[12];
    uint8_t key[32];
    env->GetByteArrayRegion(shares128Arr, 0, 128, reinterpret_cast<jbyte*>(shares));
    env->GetByteArrayRegion(maskNonce12Arr, 0, 12, reinterpret_cast<jbyte*>(nonce));

    vortex_reconstruct_key_4way(shares, nonce, key);

    jbyteArray result = env->NewByteArray(32);
    if (result) {
        env->SetByteArrayRegion(result, 0, 32, reinterpret_cast<const jbyte*>(key));
    }
    vortex_secure_zero(shares, sizeof(shares));
    vortex_secure_zero(nonce, sizeof(nonce));
    vortex_secure_zero(key, sizeof(key));
    return result;
}

/**
 * Native-Only Triple-Layer Dual-Cascade AEAD Seal
 * (ChaCha20 RFC 8439 + Polymorphic S-Box + AES-256-GCM NIST + Stealth Tag Cloaking).
 */
extern "C"
JNIEXPORT jbyteArray JNICALL
Java_com_github_vortexvpn_service_sharing_VortexNativeBridge_nativeAeadSeal(
        JNIEnv* env,
        jclass /* clazz */,
        jbyteArray key32Arr,
        jbyteArray iv12Arr,
        jbyteArray aadArr,
        jbyteArray plaintextArr
) {
    if (!key32Arr || !iv12Arr || !plaintextArr) return nullptr;
    if (env->GetArrayLength(key32Arr) != 32 || env->GetArrayLength(iv12Arr) != 12) return nullptr;

    uint8_t key[32];
    uint8_t iv[12];
    env->GetByteArrayRegion(key32Arr, 0, 32, reinterpret_cast<jbyte*>(key));
    env->GetByteArrayRegion(iv12Arr, 0, 12, reinterpret_cast<jbyte*>(iv));

    jsize aad_len = aadArr ? env->GetArrayLength(aadArr) : 0;
    uint8_t* aad_buf = nullptr;
    if (aad_len > 0) {
        aad_buf = static_cast<uint8_t*>(malloc(static_cast<size_t>(aad_len)));
        if (!aad_buf) {
            vortex_secure_zero(key, sizeof(key));
            return nullptr;
        }
        env->GetByteArrayRegion(aadArr, 0, aad_len, reinterpret_cast<jbyte*>(aad_buf));
    }

    jsize pt_len = env->GetArrayLength(plaintextArr);
    uint8_t* pt_buf = static_cast<uint8_t*>(malloc(static_cast<size_t>(pt_len > 0 ? pt_len : 1)));
    uint8_t* ct_buf = static_cast<uint8_t*>(malloc(static_cast<size_t>(pt_len) + 16));
    if (!pt_buf || !ct_buf) {
        if (aad_buf) { vortex_secure_zero(aad_buf, static_cast<size_t>(aad_len)); free(aad_buf); }
        if (pt_buf) free(pt_buf);
        if (ct_buf) free(ct_buf);
        vortex_secure_zero(key, sizeof(key));
        return nullptr;
    }
    if (pt_len > 0) {
        env->GetByteArrayRegion(plaintextArr, 0, pt_len, reinterpret_cast<jbyte*>(pt_buf));
    }

    vortex_dual_cascade_aead_seal(
            key, iv,
            aad_buf, static_cast<size_t>(aad_len),
            pt_buf, static_cast<size_t>(pt_len),
            ct_buf
    );

    jbyteArray result = env->NewByteArray(pt_len + 16);
    if (result) {
        env->SetByteArrayRegion(result, 0, pt_len + 16, reinterpret_cast<const jbyte*>(ct_buf));
    }

    if (aad_buf) { vortex_secure_zero(aad_buf, static_cast<size_t>(aad_len)); free(aad_buf); }
    vortex_secure_zero(pt_buf, static_cast<size_t>(pt_len));
    free(pt_buf);
    vortex_secure_zero(ct_buf, static_cast<size_t>(pt_len) + 16);
    free(ct_buf);
    vortex_secure_zero(key, sizeof(key));
    vortex_secure_zero(iv, sizeof(iv));
    return result;
}

/**
 * Native-Only Triple-Layer Dual-Cascade AEAD Open
 * (Stealth Tag Uncloaking + AES-256-GCM 128-bit Constant-Time Verification + ChaCha20/S-Box Decryption).
 */
extern "C"
JNIEXPORT jbyteArray JNICALL
Java_com_github_vortexvpn_service_sharing_VortexNativeBridge_nativeAeadOpen(
        JNIEnv* env,
        jclass /* clazz */,
        jbyteArray key32Arr,
        jbyteArray iv12Arr,
        jbyteArray aadArr,
        jbyteArray ciphertextWithTagArr
) {
    if (!key32Arr || !iv12Arr || !ciphertextWithTagArr) return nullptr;
    if (env->GetArrayLength(key32Arr) != 32 || env->GetArrayLength(iv12Arr) != 12) return nullptr;
    jsize total_len = env->GetArrayLength(ciphertextWithTagArr);
    if (total_len < 16) return nullptr;
    jsize ct_len = total_len - 16;

    uint8_t key[32];
    uint8_t iv[12];
    env->GetByteArrayRegion(key32Arr, 0, 32, reinterpret_cast<jbyte*>(key));
    env->GetByteArrayRegion(iv12Arr, 0, 12, reinterpret_cast<jbyte*>(iv));

    jsize aad_len = aadArr ? env->GetArrayLength(aadArr) : 0;
    uint8_t* aad_buf = nullptr;
    if (aad_len > 0) {
        aad_buf = static_cast<uint8_t*>(malloc(static_cast<size_t>(aad_len)));
        if (!aad_buf) {
            vortex_secure_zero(key, sizeof(key));
            return nullptr;
        }
        env->GetByteArrayRegion(aadArr, 0, aad_len, reinterpret_cast<jbyte*>(aad_buf));
    }

    uint8_t* ct_buf = static_cast<uint8_t*>(malloc(static_cast<size_t>(total_len)));
    uint8_t* pt_buf = static_cast<uint8_t*>(malloc(static_cast<size_t>(ct_len > 0 ? ct_len : 1)));
    if (!ct_buf || !pt_buf) {
        if (aad_buf) { vortex_secure_zero(aad_buf, static_cast<size_t>(aad_len)); free(aad_buf); }
        if (ct_buf) free(ct_buf);
        if (pt_buf) free(pt_buf);
        vortex_secure_zero(key, sizeof(key));
        return nullptr;
    }
    env->GetByteArrayRegion(ciphertextWithTagArr, 0, total_len, reinterpret_cast<jbyte*>(ct_buf));

    bool auth_ok = vortex_dual_cascade_aead_open(
            key, iv,
            aad_buf, static_cast<size_t>(aad_len),
            ct_buf, static_cast<size_t>(total_len),
            pt_buf
    );

    jbyteArray result = nullptr;
    if (auth_ok) {
        result = env->NewByteArray(ct_len);
        if (result && ct_len > 0) {
            env->SetByteArrayRegion(result, 0, ct_len, reinterpret_cast<const jbyte*>(pt_buf));
        }
    }

    if (aad_buf) { vortex_secure_zero(aad_buf, static_cast<size_t>(aad_len)); free(aad_buf); }
    vortex_secure_zero(ct_buf, static_cast<size_t>(total_len));
    free(ct_buf);
    vortex_secure_zero(pt_buf, static_cast<size_t>(ct_len));
    free(pt_buf);
    vortex_secure_zero(key, sizeof(key));
    vortex_secure_zero(iv, sizeof(iv));
    return result;
}

/**
 * Cloaks an `EncryptedEnvelope` JSON payload into an indistinguishable binary stealth blob ("VX5E")
 * so that `v1e` links and `.vtx` archives do not expose any JSON structure or field names
 * (`cipherSuite`, `saltB64`, `ivOuterB64`, `ciphertextB64`).
 */
extern "C"
JNIEXPORT jbyteArray JNICALL
Java_com_github_vortexvpn_service_sharing_VortexNativeBridge_nativeCloakStealthEnvelope(
        JNIEnv* env,
        jclass /* clazz */,
        jbyteArray rawEnvelopeBytesArr,
        jbyteArray nonce12Arr
) {
    if (!rawEnvelopeBytesArr || !nonce12Arr) return nullptr;
    if (env->GetArrayLength(nonce12Arr) != 12) return nullptr;
    jsize in_len = env->GetArrayLength(rawEnvelopeBytesArr);
    if (in_len <= 0) return nullptr;

    uint8_t nonce[12];
    env->GetByteArrayRegion(nonce12Arr, 0, 12, reinterpret_cast<jbyte*>(nonce));

    uint8_t wb_arx[32];
    uint8_t cloak_key[32];
    uint8_t mac_key[32];
    vortex_compute_whitebox_arx_32(wb_arx);
    derive_cascade_subkey_obf(wb_arx, OBF_LBL_ENV_STREAM, sizeof(OBF_LBL_ENV_STREAM), nonce, cloak_key);
    derive_cascade_subkey_obf(wb_arx, OBF_LBL_ENV_MAC, sizeof(OBF_LBL_ENV_MAC), nonce, mac_key);

    // Format: [4B magic "VX5E"][12B nonce][in_len cloaked bytes][16B truncated HMAC-SHA256 tag]
    size_t out_len = 4 + 12 + static_cast<size_t>(in_len) + 16;
    uint8_t* in_buf = static_cast<uint8_t*>(malloc(static_cast<size_t>(in_len)));
    uint8_t* out_buf = static_cast<uint8_t*>(malloc(out_len));
    if (!in_buf || !out_buf) {
        if (in_buf) free(in_buf);
        if (out_buf) free(out_buf);
        vortex_secure_zero(wb_arx, sizeof(wb_arx));
        vortex_secure_zero(cloak_key, sizeof(cloak_key));
        vortex_secure_zero(mac_key, sizeof(mac_key));
        return nullptr;
    }

    env->GetByteArrayRegion(rawEnvelopeBytesArr, 0, in_len, reinterpret_cast<jbyte*>(in_buf));

    out_buf[0] = 0x56; // 'V'
    out_buf[1] = 0x58; // 'X'
    out_buf[2] = 0x35; // '5'
    out_buf[3] = 0x45; // 'E'
    memcpy(out_buf + 4, nonce, 12);

    apply_chacha20_polymorphic_layer(cloak_key, nonce, 7u, in_buf, out_buf + 16, static_cast<size_t>(in_len), true);

    uint8_t full_mac[32];
    vortex_hmac_sha256(mac_key, 32, out_buf, 16 + static_cast<size_t>(in_len), full_mac);
    memcpy(out_buf + 16 + in_len, full_mac, 16);

    jbyteArray result = env->NewByteArray(static_cast<jsize>(out_len));
    if (result) {
        env->SetByteArrayRegion(result, 0, static_cast<jsize>(out_len), reinterpret_cast<const jbyte*>(out_buf));
    }

    vortex_secure_zero(in_buf, static_cast<size_t>(in_len));
    free(in_buf);
    vortex_secure_zero(out_buf, out_len);
    free(out_buf);
    vortex_secure_zero(wb_arx, sizeof(wb_arx));
    vortex_secure_zero(cloak_key, sizeof(cloak_key));
    vortex_secure_zero(mac_key, sizeof(mac_key));
    vortex_secure_zero(full_mac, sizeof(full_mac));
    return result;
}

/**
 * Uncloaks a stealth-cloaked "VX5E" envelope back into JSON bytes inside native memory,
 * or transparently returns legacy uncloaked JSON bytes if the header is not "VX5E".
 */
extern "C"
JNIEXPORT jbyteArray JNICALL
Java_com_github_vortexvpn_service_sharing_VortexNativeBridge_nativeUncloakStealthEnvelope(
        JNIEnv* env,
        jclass /* clazz */,
        jbyteArray cloakedBytesArr
) {
    if (!cloakedBytesArr) return nullptr;
    jsize total_len = env->GetArrayLength(cloakedBytesArr);
    if (total_len <= 0) return nullptr;

    uint8_t header[4] = {0};
    if (total_len >= 4) {
        env->GetByteArrayRegion(cloakedBytesArr, 0, 4, reinterpret_cast<jbyte*>(header));
    }
    // If not a "VX5E" stealth-cloaked blob, return as-is for backward compatibility with legacy JSON envelopes
    if (total_len < 32 || header[0] != 0x56 || header[1] != 0x58 || header[2] != 0x35 || header[3] != 0x45) {
        return cloakedBytesArr;
    }

    size_t body_len = static_cast<size_t>(total_len) - 32;
    uint8_t* in_buf = static_cast<uint8_t*>(malloc(static_cast<size_t>(total_len)));
    uint8_t* out_buf = static_cast<uint8_t*>(malloc(body_len > 0 ? body_len : 1));
    if (!in_buf || !out_buf) {
        if (in_buf) free(in_buf);
        if (out_buf) free(out_buf);
        return nullptr;
    }
    env->GetByteArrayRegion(cloakedBytesArr, 0, total_len, reinterpret_cast<jbyte*>(in_buf));

    uint8_t nonce[12];
    memcpy(nonce, in_buf + 4, 12);

    uint8_t wb_arx[32];
    uint8_t cloak_key[32];
    uint8_t mac_key[32];
    vortex_compute_whitebox_arx_32(wb_arx);
    derive_cascade_subkey_obf(wb_arx, OBF_LBL_ENV_STREAM, sizeof(OBF_LBL_ENV_STREAM), nonce, cloak_key);
    derive_cascade_subkey_obf(wb_arx, OBF_LBL_ENV_MAC, sizeof(OBF_LBL_ENV_MAC), nonce, mac_key);

    uint8_t full_mac[32];
    vortex_hmac_sha256(mac_key, 32, in_buf, 16 + body_len, full_mac);
    int mac_diff = vortex_ct_memcmp(full_mac, in_buf + 16 + body_len, 16);

    jbyteArray result = nullptr;
    if (mac_diff == 0) {
        apply_chacha20_polymorphic_layer(cloak_key, nonce, 7u, in_buf + 16, out_buf, body_len, false);
        result = env->NewByteArray(static_cast<jsize>(body_len));
        if (result && body_len > 0) {
            env->SetByteArrayRegion(result, 0, static_cast<jsize>(body_len), reinterpret_cast<const jbyte*>(out_buf));
        }
    }

    vortex_secure_zero(in_buf, static_cast<size_t>(total_len));
    free(in_buf);
    vortex_secure_zero(out_buf, body_len);
    free(out_buf);
    vortex_secure_zero(wb_arx, sizeof(wb_arx));
    vortex_secure_zero(cloak_key, sizeof(cloak_key));
    vortex_secure_zero(mac_key, sizeof(mac_key));
    vortex_secure_zero(full_mac, sizeof(full_mac));
    return result;
}

extern "C"
JNIEXPORT jbyteArray JNICALL
Java_com_github_vortexvpn_service_sharing_VortexNativeBridge_nativeTransformWhiteBoxFeistel32(
        JNIEnv* env,
        jclass /* clazz */,
        jbyteArray input32Arr,
        jbyteArray contextBytesArr,
        jint domainTag,
        jint simTracerPid,
        jint simIntrusionMask
) {
    if (!input32Arr || env->GetArrayLength(input32Arr) != 32) return nullptr;
    uint8_t in_key[32];
    env->GetByteArrayRegion(input32Arr, 0, 32, reinterpret_cast<jbyte*>(in_key));

    jsize ctx_len = contextBytesArr ? env->GetArrayLength(contextBytesArr) : 0;
    uint8_t* ctx_buf = nullptr;
    if (ctx_len > 0) {
        ctx_buf = static_cast<uint8_t*>(malloc(static_cast<size_t>(ctx_len)));
        if (!ctx_buf) {
            vortex_secure_zero(in_key, sizeof(in_key));
            return nullptr;
        }
        env->GetByteArrayRegion(contextBytesArr, 0, ctx_len, reinterpret_cast<jbyte*>(ctx_buf));
    }

    uint32_t syndrome = compute_native_live_tamper_syndrome(simTracerPid, simIntrusionMask);
    uint8_t out_key[32];
    vortex_whitebox_feistel_sponge_32(
            in_key,
            ctx_buf ? ctx_buf : reinterpret_cast<const uint8_t*>(""),
            static_cast<size_t>(ctx_len > 0 ? ctx_len : 0),
            static_cast<uint32_t>(domainTag),
            syndrome,
            out_key
    );

    jbyteArray ret = env->NewByteArray(32);
    if (ret) {
        env->SetByteArrayRegion(ret, 0, 32, reinterpret_cast<const jbyte*>(out_key));
    }
    if (ctx_buf) {
        vortex_secure_zero(ctx_buf, static_cast<size_t>(ctx_len));
        free(ctx_buf);
    }
    vortex_secure_zero(in_key, sizeof(in_key));
    vortex_secure_zero(out_key, sizeof(out_key));
    return ret;
}


