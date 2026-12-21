// SPDX-License-Identifier: Apache-2.0
// Mahoraga v0 - Dual-Target Intrinsics (OpenASIP _TCE_* + Portable C99)
#ifndef MAHORAGA_INTRINSICS_H
#define MAHORAGA_INTRINSICS_H

#include <stdint.h>

#if defined(__MAHORAGA__)

#define mhg_pext(val, mask)          ({ uint32_t _r; _TCE_PEXT((val), (mask), _r); _r; })
#define mhg_bext(val, off_wid)       ({ uint32_t _r; _TCE_BEXT((val), (off_wid), _r); _r; })
#define mhg_swar_add8_sat(a, b)      ({ uint32_t _r; _TCE_SWAR_ADD8_SAT((a), (b), _r); _r; })
#define mhg_swar_add16_sat(a, b)     ({ uint32_t _r; _TCE_SWAR_ADD16_SAT((a), (b), _r); _r; })
#define mhg_swar_cmp_eq8(a, b)       ({ uint32_t _r; _TCE_SWAR_CMP_EQ8((a), (b), _r); _r; })
#define mhg_dot8(a, b)               ({ int32_t  _r; _TCE_DOT8((a), (b), _r); _r; })
#define mhg_popcnt(a)                ({ uint32_t _r; _TCE_POPCNT((a), _r); _r; })
#define mhg_clz(a)                   ({ uint32_t _r; _TCE_CLZ((a), _r); _r; })
#define mhg_rol(a, sh)               ({ uint32_t _r; _TCE_ROL((a), (sh), _r); _r; })
#define mhg_ror(a, sh)               ({ uint32_t _r; _TCE_ROR((a), (sh), _r); _r; })

#else

static inline uint32_t mhg_pext(uint32_t val, uint32_t mask) {
    uint32_t res = 0;
    uint32_t k = 0;
    for (uint32_t i = 0; i < 32; i++) {
        if ((mask >> i) & 1U) {
            if ((val >> i) & 1U) {
                res |= (1U << k);
            }
            k++;
        }
    }
    return res;
}

static inline uint32_t mhg_bext(uint32_t val, uint32_t off_wid) {
    uint32_t off = off_wid & 0x3FU;
    uint32_t wid = (off_wid >> 6) & 0x3FU;
    uint32_t mask = (wid >= 32U) ? 0xFFFFFFFFU : ((1U << wid) - 1U);
    return (val >> off) & mask;
}

static inline uint32_t mhg_swar_add8_sat(uint32_t a, uint32_t b) {
    uint32_t res = 0;
    for (uint32_t i = 0; i < 4; i++) {
        int8_t sa = (int8_t)((a >> (i * 8U)) & 0xFFU);
        int8_t sb = (int8_t)((b >> (i * 8U)) & 0xFFU);
        int32_t sum = (int32_t)sa + (int32_t)sb;
        if (sum > 127) sum = 127;
        if (sum < -128) sum = -128;
        res |= ((uint32_t)((uint8_t)sum)) << (i * 8U);
    }
    return res;
}

static inline uint32_t mhg_swar_add16_sat(uint32_t a, uint32_t b) {
    uint32_t res = 0;
    for (uint32_t i = 0; i < 2; i++) {
        int16_t sa = (int16_t)((a >> (i * 16U)) & 0xFFFFU);
        int16_t sb = (int16_t)((b >> (i * 16U)) & 0xFFFFU);
        int32_t sum = (int32_t)sa + (int32_t)sb;
        if (sum > 32767) sum = 32767;
        if (sum < -32768) sum = -32768;
        res |= ((uint32_t)((uint16_t)sum)) << (i * 16U);
    }
    return res;
}

static inline uint32_t mhg_swar_cmp_eq8(uint32_t a, uint32_t b) {
    uint32_t res = 0;
    for (uint32_t i = 0; i < 4; i++) {
        uint32_t ba = (a >> (i * 8U)) & 0xFFU;
        uint32_t bb = (b >> (i * 8U)) & 0xFFU;
        if (ba == bb) {
            res |= (0xFFU << (i * 8U));
        }
    }
    return res;
}

static inline int32_t mhg_dot8(uint32_t a, uint32_t b) {
    int32_t acc = 0;
    for (uint32_t i = 0; i < 4; i++) {
        int8_t sa = (int8_t)((a >> (i * 8U)) & 0xFFU);
        int8_t sb = (int8_t)((b >> (i * 8U)) & 0xFFU);
        acc += (int32_t)sa * (int32_t)sb;
    }
    return acc;
}

static inline uint32_t mhg_popcnt(uint32_t a) {
    uint32_t c = 0;
    while (a) {
        c += (a & 1U);
        a >>= 1U;
    }
    return c;
}

static inline uint32_t mhg_clz(uint32_t a) {
    if (a == 0U) return 32U;
    uint32_t c = 0;
    for (int i = 31; i >= 0; i--) {
        if ((a >> (uint32_t)i) & 1U) break;
        c++;
    }
    return c;
}

static inline uint32_t mhg_rol(uint32_t a, uint32_t sh) {
    sh &= 31U;
    return sh ? ((a << sh) | (a >> (32U - sh))) : a;
}

static inline uint32_t mhg_ror(uint32_t a, uint32_t sh) {
    sh &= 31U;
    return sh ? ((a >> sh) | (a << (32U - sh))) : a;
}

#endif // __MAHORAGA__ || __TCE__
#endif // MAHORAGA_INTRINSICS_H
