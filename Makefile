CC ?= cc
AR ?= ar
CFLAGS ?= -O2
WARN := -Wall -Wextra -Werror
INC := -Iinclude -Isrc/engine

CORE_SRCS := $(sort $(wildcard src/core/*.c))
ENGINE_SRCS := $(sort $(wildcard src/engine/*.c))
CLI_LIB_SRCS := src/cli/cli.c
CLI_MAIN_SRC := src/cli/main.c
LOADER_SRC := src/loader/loader.c

CORE_OBJS := $(patsubst src/%.c,build/obj/%.o,$(CORE_SRCS))
ENGINE_OBJS := $(patsubst src/%.c,build/obj/%.o,$(ENGINE_SRCS))
CLI_LIB_OBJS := $(patsubst src/%.c,build/obj/%.o,$(CLI_LIB_SRCS))

UNIT_TESTS := \
	build/test_path \
	build/test_cli \
	build/test_l2s \
	build/test_mounts \
	build/test_scratch \
	build/test_fakeid \
	build/test_cow \
	build/test_ipctab \
	build/test_rtnl \
	build/test_unixsock \
	build/test_procfd \
	build/test_qemu \
	build/test_ipcd \
	build/test_gptrace \
	build/test_api

.PHONY: all core test clean

all: build/libleanrootcore.a build/libleanroot.a build/leanroot build/leanroot-loader

core: build/libleanrootcore.a

build/obj/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(WARN) $(INC) -c $< -o $@

build/libleanrootcore.a: $(CORE_OBJS)
	@mkdir -p build
	rm -f $@
	$(AR) rcs $@ $^

build/libleanroot.a: $(CORE_OBJS) $(ENGINE_OBJS) $(CLI_LIB_OBJS)
	@mkdir -p build
	rm -f $@
	$(AR) rcs $@ $^

build/leanroot: $(CLI_MAIN_SRC) build/libleanroot.a
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ $(CLI_MAIN_SRC) build/libleanroot.a

build/leanroot-loader: $(LOADER_SRC)
	@mkdir -p build
	$(CC) -static -nostdlib -fno-builtin -O2 $(WARN) \
		-Wl,-Ttext-segment=0x2000000000 -Wl,-z,max-page-size=16384 -o $@ $(LOADER_SRC)

build/test_path: tests/unit/test_path.c src/engine/path.c src/engine/procfd.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ tests/unit/test_path.c src/engine/path.c src/engine/procfd.c

build/test_cli: tests/unit/test_cli_procstat.c src/cli/cli.c src/engine/procstat.c src/engine/path.c src/engine/procfd.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ tests/unit/test_cli_procstat.c src/cli/cli.c src/engine/procstat.c src/engine/path.c src/engine/procfd.c

build/test_l2s: tests/unit/test_l2s.c src/engine/l2s.c src/engine/procfd.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ tests/unit/test_l2s.c src/engine/l2s.c src/engine/procfd.c

build/test_cow: tests/unit/test_cow.c src/engine/cow.c src/engine/l2s.c src/engine/procfd.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ tests/unit/test_cow.c src/engine/cow.c src/engine/l2s.c src/engine/procfd.c

build/test_mounts: tests/unit/test_mounts.c src/engine/mounts.c src/engine/path.c src/engine/procfd.c src/core/userns.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ tests/unit/test_mounts.c src/engine/mounts.c src/engine/path.c src/engine/procfd.c src/core/userns.c

build/test_scratch: tests/unit/test_scratch.c src/engine/tracee.c src/engine/ptrace.c src/engine/mounts.c src/engine/path.c src/engine/procfd.c src/core/creds.c src/core/userns.c src/core/bpf.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ tests/unit/test_scratch.c src/engine/tracee.c src/engine/ptrace.c src/engine/mounts.c src/engine/path.c src/engine/procfd.c src/core/creds.c src/core/userns.c src/core/bpf.c

build/test_fakeid: tests/unit/test_fakeid.c src/core/creds.c src/core/userns.c src/core/bpf.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ tests/unit/test_fakeid.c src/core/creds.c src/core/userns.c src/core/bpf.c

build/test_ipctab: tests/unit/test_ipctab.c src/core/semtab.c src/core/msgtab.c src/core/shmtab.c src/core/creds.c src/core/userns.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ tests/unit/test_ipctab.c src/core/semtab.c src/core/msgtab.c src/core/shmtab.c src/core/creds.c src/core/userns.c

build/test_rtnl: tests/unit/test_rtnl.c src/core/rtnl.c src/core/creds.c src/core/userns.c src/core/bpf.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ tests/unit/test_rtnl.c src/core/rtnl.c src/core/creds.c src/core/userns.c src/core/bpf.c -lpthread

build/test_unixsock: tests/unit/test_unixsock.c src/engine/unixsock.c src/engine/path.c src/engine/procfd.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ tests/unit/test_unixsock.c src/engine/unixsock.c src/engine/path.c src/engine/procfd.c

build/test_procfd: tests/unit/test_procfd.c src/engine/procfd.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ tests/unit/test_procfd.c src/engine/procfd.c

build/test_qemu: tests/unit/test_qemu.c src/engine/qemu.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ tests/unit/test_qemu.c src/engine/qemu.c

build/test_ipcd: tests/unit/test_ipcd.c src/engine/ipcd.c src/core/shmtab.c src/core/semtab.c src/core/msgtab.c src/core/creds.c src/core/userns.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ tests/unit/test_ipcd.c src/engine/ipcd.c src/core/shmtab.c src/core/semtab.c src/core/msgtab.c src/core/creds.c src/core/userns.c

build/test_gptrace: tests/unit/test_gptrace.c build/libleanroot.a
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ tests/unit/test_gptrace.c build/libleanroot.a

build/test_api: tests/unit/test_api.c build/libleanroot.a
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ tests/unit/test_api.c build/libleanroot.a

test: $(UNIT_TESTS)
	@for t in $(UNIT_TESTS); do echo "=== $$t ==="; ./$$t || exit 1; done

clean:
	rm -rf build
