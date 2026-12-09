obj-m := argusdroid.o

argusdroid-y := src/argus_main.o \
		src/argus_ring.o \
		src/argus_filter.o \
		src/argus_proc.o \
		src/argus_syscall.o \
		src/argus_semantic.o \
		src/argus_path.o \
		src/argus_scratch.o \
		src/argus_stats.o \
		src/argus_trace.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD := $(CURDIR)
HOSTCC ?= cc

ccflags-y += -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -Wno-error
ccflags-y += -I$(src)/include/uapi -I$(src)/src
ccflags-y += -I$(srctree)/fs
ccflags-y += -I$(srctree)/drivers/android

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
	rm -rf build

test-abi:
	mkdir -p build
	$(HOSTCC) -std=c11 -Wall -Wextra -Werror -Iinclude/uapi \
		tests/abi_layout_test.c -o build/abi_layout_test
	./build/abi_layout_test

.PHONY: all clean test-abi
