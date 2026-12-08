#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef __NR_open_tree
#define __NR_open_tree 428
#endif
#ifndef __NR_move_mount
#define __NR_move_mount 429
#endif
#ifndef __NR_fsopen
#define __NR_fsopen 430
#endif
#ifndef __NR_fsconfig
#define __NR_fsconfig 431
#endif
#ifndef __NR_fsmount
#define __NR_fsmount 432
#endif
#ifndef __NR_mount_setattr
#define __NR_mount_setattr 442
#endif
#ifndef __NR_umount2
#define __NR_umount2 39
#endif

#ifndef FSCONFIG_SET_STRING
#define FSCONFIG_SET_STRING 1
#endif
#ifndef FSCONFIG_CMD_CREATE
#define FSCONFIG_CMD_CREATE 6
#endif
#ifndef OPEN_TREE_CLONE
#define OPEN_TREE_CLONE 1
#endif
#ifndef MOVE_MOUNT_F_EMPTY_PATH
#define MOVE_MOUNT_F_EMPTY_PATH 0x00000004
#endif

struct mount_attr {
	unsigned long long attr_set;
	unsigned long long attr_clr;
	unsigned long long propagation;
	unsigned int userns_fd;
};

static void report(const char *what, long ret)
{
	printf("%s: %ld (%s)\n", what, ret, ret < 0 ? strerror(errno) : "ok");
}

int main(void)
{
	const char *src = "/data/local/tmp/nz_api_src";
	const char *dst = "/data/local/tmp/nz_api_dst";
	struct mount_attr attr = { 0 };
	int tfd;
	int fsfd;
	int mfd;
	long ret;

	mkdir(src, 0777);
	mkdir(dst, 0777);

	ret = mount("tmpfs", src, "tmpfs", 0, NULL);
	report("mount src", ret);

	ret = syscall(__NR_move_mount, AT_FDCWD, src, AT_FDCWD, dst, 0);
	report("move_mount src->dst", ret);
	syscall(__NR_umount2, dst, MNT_DETACH);

	tfd = syscall(__NR_open_tree, AT_FDCWD, src, OPEN_TREE_CLONE | O_CLOEXEC);
	report("open_tree src", tfd);
	if (tfd >= 0) {
		ret = syscall(__NR_move_mount, tfd, "", AT_FDCWD, dst,
			      MOVE_MOUNT_F_EMPTY_PATH);
		report("move_mount clone->dst", ret);
		syscall(__NR_umount2, dst, MNT_DETACH);
		close(tfd);
	}

	ret = syscall(__NR_mount_setattr, AT_FDCWD, src, 0, &attr,
		      sizeof(attr));
	report("mount_setattr src", ret);

	fsfd = syscall(__NR_fsopen, "tmpfs", 0);
	report("fsopen", fsfd);
	if (fsfd >= 0) {
		ret = syscall(__NR_fsconfig, fsfd, FSCONFIG_SET_STRING,
			      "source", "tmpfs", 0);
		report("fsconfig source", ret);

		ret = syscall(__NR_fsconfig, fsfd, FSCONFIG_CMD_CREATE,
			      NULL, NULL, 0);
		report("fsconfig create", ret);

		mfd = syscall(__NR_fsmount, fsfd, 0, 0);
		report("fsmount", mfd);
		if (mfd >= 0) {
			ret = syscall(__NR_move_mount, mfd, "", AT_FDCWD, dst,
				      MOVE_MOUNT_F_EMPTY_PATH);
			report("move_mount fd->dst", ret);
			syscall(__NR_umount2, dst, MNT_DETACH);
			close(mfd);
		}
		close(fsfd);
	}

	syscall(__NR_umount2, src, MNT_DETACH);
	return 0;
}
