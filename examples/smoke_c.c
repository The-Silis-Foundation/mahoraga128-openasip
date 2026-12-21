// SPDX-License-Identifier: Apache-2.0
// Bare-metal C smoke test for Mahoraga v0.4 + OpenASIP (tcecc)
#include <stdint.h>

__attribute__((noinline))
static uint32_t fib(uint32_t n) {
    uint32_t a = 0, b = 1;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t t = a + b;
        a = b;
        b = t;
    }
    return a;
}

__attribute__((noinline))
static uint32_t sum_array(const uint32_t *arr, uint32_t len) {
    uint32_t acc = 0;
    for (uint32_t i = 0; i < len; i++) {
        acc += arr[i];
    }
    return acc;
}

int main(void) {
    static const uint32_t vals[6] = {3, 1, 4, 1, 5, 9};
    uint32_t f = fib(10);          // 55
    uint32_t s = sum_array(vals, 6); // 23
    uint32_t chk = (f << 16) ^ (s * 0x9E3779B1U) ^ 0xA5A55A5AU;
    volatile uint32_t *out = (volatile uint32_t *)0x80000000U;
    *out = chk;
    return (int)chk;
}
