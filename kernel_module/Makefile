obj-m := neozygisk_mnt_audit.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD := $(CURDIR)

ccflags-y := -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -Wno-error
ccflags-y += -I$(srctree)/fs

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

.PHONY: all clean
