// SPDX-License-Identifier: Apache-2.0
// Mahoraga v0.4 - OpenASIP OSAL Behavioral Definitions for ttasim
#include "OSAL.hh"

OPERATION(PEXT)
TRIGGER
    uint32_t val = UINT(1), mask = UINT(2), res = 0, k = 0;
    for (int i = 0; i < 32; i++) {
        if ((mask >> i) & 1U) {
            if ((val >> i) & 1U) res |= (1U << k);
            k++;
        }
    }
    IO(3) = res;
END_TRIGGER;
END_OPERATION(PEXT)

OPERATION(BEXT)
TRIGGER
    uint32_t val = UINT(1), ow = UINT(2);
    uint32_t off = ow & 0x3FU, wid = (ow >> 6) & 0x3FU;
    uint32_t m = (wid >= 32U) ? 0xFFFFFFFFU : ((1U << wid) - 1U);
    IO(3) = (val >> off) & m;
END_TRIGGER;
END_OPERATION(BEXT)

OPERATION(BINS)
TRIGGER
    uint32_t dst = UINT(1), src = UINT(2), ow = UINT(3);
    uint32_t off = ow & 0x3FU, wid = (ow >> 6) & 0x3FU;
    uint32_t m = (wid >= 32U) ? 0xFFFFFFFFU : ((1U << wid) - 1U);
    IO(4) = (dst & ~(m << off)) | ((src & m) << off);
END_TRIGGER;
END_OPERATION(BINS)

OPERATION(SWAR_ADD8_SAT)
TRIGGER
    uint32_t a = UINT(1), b = UINT(2), res = 0;
    for (int i = 0; i < 4; i++) {
        int8_t sa = (int8_t)((a >> (i * 8)) & 0xFFU);
        int8_t sb = (int8_t)((b >> (i * 8)) & 0xFFU);
        int32_t s = (int32_t)sa + (int32_t)sb;
        if (s > 127) s = 127;
        if (s < -128) s = -128;
        res |= ((uint32_t)((uint8_t)s)) << (i * 8);
    }
    IO(3) = res;
END_TRIGGER;
END_OPERATION(SWAR_ADD8_SAT)

OPERATION(SWAR_ADD16_SAT)
TRIGGER
    uint32_t a = UINT(1), b = UINT(2), res = 0;
    for (int i = 0; i < 2; i++) {
        int16_t sa = (int16_t)((a >> (i * 16)) & 0xFFFFU);
        int16_t sb = (int16_t)((b >> (i * 16)) & 0xFFFFU);
        int32_t s = (int32_t)sa + (int32_t)sb;
        if (s > 32767) s = 32767;
        if (s < -32768) s = -32768;
        res |= ((uint32_t)((uint16_t)s)) << (i * 16);
    }
    IO(3) = res;
END_TRIGGER;
END_OPERATION(SWAR_ADD16_SAT)

OPERATION(SWAR_CMP_EQ8)
TRIGGER
    uint32_t a = UINT(1), b = UINT(2), res = 0;
    for (int i = 0; i < 4; i++) {
        if (((a >> (i * 8)) & 0xFFU) == ((b >> (i * 8)) & 0xFFU))
            res |= (0xFFU << (i * 8));
    }
    IO(3) = res;
END_TRIGGER;
END_OPERATION(SWAR_CMP_EQ8)

OPERATION(ZIP)
TRIGGER
    uint32_t a = UINT(1), b = UINT(2);
    IO(3) = (a & 0xFFU) | ((b & 0xFFU) << 8) | (((a >> 8) & 0xFFU) << 16) | (((b >> 8) & 0xFFU) << 24);
END_TRIGGER;
END_OPERATION(ZIP)

OPERATION(UNZIP)
TRIGGER
    uint32_t a = UINT(1), b = UINT(2);
    IO(3) = (a & 0xFFU) | (((a >> 16) & 0xFFU) << 8) | ((b & 0xFFU) << 16) | (((b >> 16) & 0xFFU) << 24);
END_TRIGGER;
END_OPERATION(UNZIP)

OPERATION(ROL)
TRIGGER
    uint32_t a = UINT(1), sh = UINT(2) & 31U;
    IO(3) = sh ? ((a << sh) | (a >> (32U - sh))) : a;
END_TRIGGER;
END_OPERATION(ROL)

OPERATION(ROR)
TRIGGER
    uint32_t a = UINT(1), sh = UINT(2) & 31U;
    IO(3) = sh ? ((a >> sh) | (a << (32U - sh))) : a;
END_TRIGGER;
END_OPERATION(ROR)

OPERATION(POPCNT)
TRIGGER
    IO(2) = (uint32_t)__builtin_popcount(UINT(1));
END_TRIGGER;
END_OPERATION(POPCNT)

OPERATION(CLZ)
TRIGGER
    uint32_t a = UINT(1);
    IO(2) = a ? (uint32_t)__builtin_clz(a) : 32U;
END_TRIGGER;
END_OPERATION(CLZ)

OPERATION(DOT8)
TRIGGER
    uint32_t a = UINT(1), b = UINT(2);
    int32_t acc = 0;
    for (int i = 0; i < 4; i++) {
        int8_t sa = (int8_t)((a >> (i * 8)) & 0xFFU);
        int8_t sb = (int8_t)((b >> (i * 8)) & 0xFFU);
        acc += (int32_t)sa * (int32_t)sb;
    }
    IO(3) = (uint32_t)acc;
END_TRIGGER;
END_OPERATION(DOT8)

OPERATION(MAC)
TRIGGER
    IO(3) = (uint32_t)(INT(1) * INT(2));
END_TRIGGER;
END_OPERATION(MAC)
