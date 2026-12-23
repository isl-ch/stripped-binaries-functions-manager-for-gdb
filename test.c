#include <stdio.h>

/* A small, deterministic program for comparing GDB's PIE and non-PIE views. */
static __attribute__((noinline)) int triangular(int n) {
    return n * (n + 1) / 2;
}

static __attribute__((noinline)) int sum_of_squares(int n) {
    int total = 0;
    for (int i = 1; i <= n; ++i) {
        total += i * i;
    }
    return total;
}

static __attribute__((noinline)) int score(int n) {
    return triangular(n) + sum_of_squares(n);
}

int main(void) {
    const int result = score(5);
    printf("score(5) = %d\n", result);
    return result == 70 ? 0 : 1;
}
