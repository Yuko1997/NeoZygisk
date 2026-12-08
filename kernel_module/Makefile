obj-m := neozygisk_kernel.o

neozygisk_kernel-y := neozygisk_kernel_main.o neozygisk_lifecycle.o \
                      neozygisk_path_hide.o neozygisk_mnt_guard.o \
                      neozygisk_module_hide.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD := $(CURDIR)

ccflags-y := -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -Wno-error
ccflags-y += -I$(srctree)/fs

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

.PHONY: all clean
