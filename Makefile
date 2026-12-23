CC = gcc
DEMO_FLAGS = -std=c11 -O0 -fno-omit-frame-pointer -fasynchronous-unwind-tables
PWNDBG_FLAGS = $(if $(PWNDBG),--pwndbg "$(PWNDBG)")

.PHONY: all test clean
all: test-pie test-nopie

test-pie: test.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(DEMO_FLAGS) -fPIE -pie -s $< -o $@

test-nopie: test.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(DEMO_FLAGS) -fno-pie -no-pie -s $< -o $@

test: all
	./test-pie
	./test-nopie
	python3 tests/test_fn.py $(PWNDBG_FLAGS)
	python3 tests/test_startup.py $(PWNDBG_FLAGS)

clean:
	rm -f test-pie test-nopie
