/* Build without optimizations so these remain separate functions. */
static __attribute__((noinline)) int triple(int x) {
    return 3 * x;
}

static __attribute__((noinline)) int plus_one(int x) {
    return triple(x) + 1;
}

int main(void) {
    return plus_one(2) != 7;
}
