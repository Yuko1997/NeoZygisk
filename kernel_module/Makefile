obj-m := neozygisk_kernel.o

neozygisk_kernel-y := neozygisk_kernel_main.o neozygisk_compat.o neozygisk_ctl.o \
                      neozygisk_lifecycle.o neozygisk_path_hide.o \
                      neozygisk_mnt_guard.o neozygisk_vma_hide.o \
                      neozygisk_fd_hide.o neozygisk_inject.o neozygisk_module_hide.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD := $(CURDIR)

ccflags-y := -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -Wno-sign-compare
ccflags-y += -Werror=implicit-function-declaration -Werror=return-type
ccflags-y += -ffile-prefix-map=$(M)=. -fdebug-prefix-map=$(M)=. -fmacro-prefix-map=$(M)=.
ccflags-y += -I$(srctree)/fs

ifeq ($(NZ_STEALTH),1)
ccflags-y += -DNZ_STEALTH=1
endif

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

.PHONY: all clean
