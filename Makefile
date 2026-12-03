# Linux-Based Application Sandbox - build file
#
#   make            build the sandbox and the test programs
#   make check      check that this system supports everything
#   make test       run the automated tests        (uses sudo)
#   make demo       run the guided demonstration   (uses sudo)
#   make install    copy the sandbox to /usr/local/bin (uses sudo)
#   make clean      remove build output and reports

CC      := gcc
CFLAGS  := -O2 -Wall -Wextra -std=gnu11
SRC     := src/main.c src/isolation.c src/limits.c src/security.c src/report.c
HDR     := src/sandbox.h
TESTS   := hello fs_escape net_test infinite_loop cpu_hog memory_hog \
           fork_bomb big_file blocked_syscall

.PHONY: all tests check test demo install uninstall clean

all: build/sandbox tests

build/sandbox: $(SRC) $(HDR)
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $(SRC)

tests: $(TESTS:%=build/tests/%)

build/tests/%: tests/%.c
	@mkdir -p build/tests
	$(CC) $(CFLAGS) -o $@ $<

check:
	./scripts/check_system.sh

test: all
	sudo ./scripts/run_tests.sh

demo: all
	sudo ./scripts/demo.sh

install: build/sandbox
	sudo install -m 0755 build/sandbox /usr/local/bin/sandbox

uninstall:
	sudo rm -f /usr/local/bin/sandbox

clean:
	rm -rf build reports
