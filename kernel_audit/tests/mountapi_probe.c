#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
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
#ifndef __NR_pivot_root
#define __NR_pivot_root 41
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
#ifndef MOUNT_ATTR_NOSUID
#define MOUNT_ATTR_NOSUID 0x00000002
#endif

struct mount_attr {
	unsigned long long attr_set;
	unsigned long long attr_clr;
	unsigned long long propagation;
	unsigned long long userns_fd;
};

static int failures;

static void report(const char *what, long ret)
{
	printf("%s: %ld (%s)\n", what, ret, ret < 0 ? strerror(errno) : "ok");
	if (ret < 0)
		failures++;
}

static int enter_private_mntns(void)
{
	if (unshare(CLONE_NEWNS) < 0) {
		report("unshare(CLONE_NEWNS)", -1);
		return -1;
	}
	if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0) {
		report("make mounts private", -1);
		return -1;
	}
	return 0;
}

static int run_mount_tests(void)
{
	const char *src = "/data/local/tmp/nz_api_src";
	const char *dst = "/data/local/tmp/nz_api_dst";
	struct mount_attr attr = { 0 };
	int tfd;
	int fsfd;
	int mfd;
	int mounted = 0;
	long ret;

	if (prctl(PR_SET_NAME, "mountapi_probe", 0, 0, 0) < 0)
		report("prctl(PR_SET_NAME)", -1);

	if (enter_private_mntns() < 0)
		return -1;

	if (mkdir(src, 0777) < 0 && errno != EEXIST)
		report("mkdir src", -1);
	if (mkdir(dst, 0777) < 0 && errno != EEXIST)
		report("mkdir dst", -1);

	ret = mount("tmpfs", src, "tmpfs", 0, NULL);
	report("mount src", ret);
	if (ret == 0)
		mounted = 1;

	if (mounted) {
		attr.attr_set = MOUNT_ATTR_NOSUID;
		ret = syscall(__NR_mount_setattr, AT_FDCWD, src, 0, &attr,
			      sizeof(attr));
		report("mount_setattr src", ret);

		ret = syscall(__NR_move_mount, AT_FDCWD, src, AT_FDCWD, dst, 0);
		report("move_mount src->dst", ret);
		if (ret == 0) {
			mounted = 0;
			syscall(__NR_umount2, dst, MNT_DETACH);
		}
	}

	if (!mounted) {
		ret = mount("tmpfs", src, "tmpfs", 0, NULL);
		report("mount src for clone", ret);
		if (ret == 0)
			mounted = 1;
	}

	if (mounted) {
		tfd = syscall(__NR_open_tree, AT_FDCWD, src,
			      OPEN_TREE_CLONE | O_CLOEXEC);
		report("open_tree src", tfd);
		if (tfd >= 0) {
			ret = syscall(__NR_move_mount, tfd, "", AT_FDCWD, dst,
				      MOVE_MOUNT_F_EMPTY_PATH);
			report("move_mount clone->dst", ret);
			if (ret == 0)
				syscall(__NR_umount2, dst, MNT_DETACH);
			close(tfd);
		}
		syscall(__NR_umount2, src, MNT_DETACH);
		mounted = 0;
	}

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
			if (ret == 0)
				syscall(__NR_umount2, dst, MNT_DETACH);
			close(mfd);
		}
		close(fsfd);
	}

	if (mounted)
		syscall(__NR_umount2, src, MNT_DETACH);
	rmdir(src);
	rmdir(dst);
	return 0;
}

static int run_ns_tests(void)
{
	const char *newroot = "/data/local/tmp/nz_pivot_new";
	const char *putold = "/data/local/tmp/nz_pivot_new/old";
	int origfd;
	long ret;

	if (prctl(PR_SET_NAME, "mountapi_ns", 0, 0, 0) < 0)
		report("prctl(PR_SET_NAME)", -1);

	origfd = open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC);
	if (origfd < 0)
		report("open original mnt ns", -1);
	else {
		ret = unshare(CLONE_NEWNS);
		report("unshare for setns test", ret);
		if (ret == 0) {
			ret = setns(origfd, 0);
			report("setns original mnt ns", ret);
		}
		close(origfd);
	}

	if (enter_private_mntns() < 0)
		return -1;

	if (mkdir(newroot, 0777) < 0 && errno != EEXIST)
		report("mkdir pivot root", -1);
	ret = mount("tmpfs", newroot, "tmpfs", 0, NULL);
	report("mount pivot root", ret);
	if (ret == 0) {
		if (mkdir(putold, 0777) < 0 && errno != EEXIST)
			report("mkdir put_old", -1);
		ret = syscall(__NR_pivot_root, newroot, putold);
		report("pivot_root", ret);
		if (ret == 0) {
			if (chdir("/") < 0)
				report("chdir /", -1);
			ret = syscall(__NR_umount2, "/old", MNT_DETACH);
			report("umount old root", ret);
			rmdir("/old");
		}
	}
	return 0;
}

static int run_comm_test(void)
{
	int fd;

	if (prctl(PR_SET_NAME, "nz\nfake=1", 0, 0, 0) < 0)
		report("prctl(PR_SET_NAME)", -1);

	fd = syscall(__NR_open_tree, AT_FDCWD, "/", 0);
	report("open_tree comm test", fd);
	if (fd >= 0)
		close(fd);
	return 0;
}

static int run_long_path_test(void)
{
	const char *base = "/data/local/tmp/nz_long_";
	char path[256];
	size_t base_len = strlen(base);
	long ret;

	memset(path, 0, sizeof(path));
	memcpy(path, base, base_len);
	memset(path + base_len, 'a', 180);

	if (prctl(PR_SET_NAME, "mountapi_long", 0, 0, 0) < 0)
		report("prctl(PR_SET_NAME)", -1);
	if (enter_private_mntns() < 0)
		return -1;

	if (mkdir(path, 0777) < 0 && errno != EEXIST)
		report("mkdir long path", -1);
	ret = mount("tmpfs", path, "tmpfs", 0, NULL);
	report("mount long path", ret);
	if (ret == 0)
		syscall(__NR_umount2, path, MNT_DETACH);
	rmdir(path);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc > 1 && strcmp(argv[1], "--ns") == 0)
		run_ns_tests();
	else if (argc > 1 && strcmp(argv[1], "--comm-inject") == 0)
		run_comm_test();
	else if (argc > 1 && strcmp(argv[1], "--long-path") == 0)
		run_long_path_test();
	else
		run_mount_tests();

	if (failures)
		printf("failures=%d\n", failures);
	return failures ? 1 : 0;
}
