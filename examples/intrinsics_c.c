// SPDX-License-Identifier: Apache-2.0
// OpenASIP custom-intrinsics test for Mahoraga v0.4
#include <stdint.h>
#include "../mahoraga_intrinsics.h"

int main(void) {
    uint32_t a = mhg_pext(0xCAFEBABEU, 0xF0F0F0F0U);
    uint32_t b = mhg_swar_add8_sat(0x7F108020U, 0x1020F030U);
    int32_t  c = mhg_dot8(0x01020304U, 0x05060708U);
    uint32_t d = mhg_clz(0x000F0000U);
    uint32_t e = mhg_rol(0x12345678U, 7U);
    uint32_t chk = a ^ b ^ (uint32_t)c ^ (d << 8) ^ e;
    volatile uint32_t *out = (volatile uint32_t *)0x80000000U;
    *out = chk;
    return (int)chk;
}
