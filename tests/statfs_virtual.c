/* statfs/fstatfs 虚拟与流式描述符回归：管道、控制台、/proc、/dev、socket、eventfd、memfd 与错误路径。 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>

#define MAGIC_TMPFS       0x01021994UL
#define MAGIC_PROC        0x00009fa0UL
#define MAGIC_PIPEFS      0x50495045UL
#define MAGIC_SOCKFS      0x534f434bUL
#define MAGIC_ANON_INODE  0x09041934UL

static void check_vfs_statfs(int fd, unsigned long exp_magic, const char *name)
{
	struct statfs st;
	memset(&st, 0xa5, sizeof(st));
	if (fstatfs(fd, &st) != 0) {
		fprintf(stderr, "FAIL %s: fstatfs errno=%d\n", name, errno);
		exit(1);
	}
	if ((unsigned long)st.f_type != exp_magic || st.f_bsize != 4096 ||
	    st.f_frsize != 4096 || st.f_namelen != 255) {
		fprintf(stderr,
			"FAIL %s: type=0x%lx(exp=0x%lx) bsize=%ld frsize=%ld namelen=%ld\n",
			name, (unsigned long)st.f_type, exp_magic,
			(long)st.f_bsize, (long)st.f_frsize, (long)st.f_namelen);
		exit(1);
	}
	printf("PASS fstatfs %s (magic=0x%lx)\n", name, (unsigned long)st.f_type);
}

static void check_path_statfs(const char *path, unsigned long exp_magic, const char *name)
{
	struct statfs st;
	memset(&st, 0xa5, sizeof(st));
	if (statfs(path, &st) != 0) {
		fprintf(stderr, "FAIL %s: statfs(%s) errno=%d\n", name, path, errno);
		exit(1);
	}
	if ((unsigned long)st.f_type != exp_magic || st.f_bsize != 4096 || st.f_namelen != 255) {
		fprintf(stderr, "FAIL %s: statfs(%s) type=0x%lx(exp=0x%lx) bsize=%ld\n",
			name, path, (unsigned long)st.f_type, exp_magic, (long)st.f_bsize);
		exit(1);
	}
	printf("PASS statfs %s (magic=0x%lx)\n", name, (unsigned long)st.f_type);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	/* 控制台 FD 0/1/2 */
	check_vfs_statfs(0, MAGIC_TMPFS, "stdin");
	check_vfs_statfs(1, MAGIC_TMPFS, "stdout");
	check_vfs_statfs(2, MAGIC_TMPFS, "stderr");

	/* 匿名管道读写两端 */
	int p[2];
	if (pipe(p) != 0) {
		perror("pipe");
		return 1;
	}
	check_vfs_statfs(p[0], MAGIC_PIPEFS, "pipe-read");
	check_vfs_statfs(p[1], MAGIC_PIPEFS, "pipe-write");
	close(p[0]);
	close(p[1]);

	/* socket / eventfd / epoll / memfd */
	int sp[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) {
		perror("socketpair");
		return 1;
	}
	check_vfs_statfs(sp[0], MAGIC_SOCKFS, "socket");
	close(sp[0]);
	close(sp[1]);

	int efd = eventfd(0, 0);
	if (efd < 0) {
		perror("eventfd");
		return 1;
	}
	check_vfs_statfs(efd, MAGIC_ANON_INODE, "eventfd");
	close(efd);

	int ep = epoll_create1(0);
	if (ep < 0) {
		perror("epoll_create1");
		return 1;
	}
	check_vfs_statfs(ep, MAGIC_ANON_INODE, "epoll");
	close(ep);

	int mfd = memfd_create("statfs_test", 0);
	if (mfd < 0) {
		perror("memfd_create");
		return 1;
	}
	check_vfs_statfs(mfd, MAGIC_TMPFS, "memfd");
	close(mfd);

	/* /proc 与 /dev 路径及 FD */
	check_path_statfs("/proc", MAGIC_PROC, "/proc");
	check_path_statfs("/proc/meminfo", MAGIC_PROC, "/proc/meminfo");
	check_path_statfs("/dev/null", MAGIC_TMPFS, "/dev/null");

	int pfd = open("/proc/meminfo", O_RDONLY);
	if (pfd < 0) {
		perror("open /proc/meminfo");
		return 1;
	}
	check_vfs_statfs(pfd, MAGIC_PROC, "fd:/proc/meminfo");
	close(pfd);

	int nfd = open("/dev/null", O_RDWR);
	if (nfd < 0) {
		perror("open /dev/null");
		return 1;
	}
	check_vfs_statfs(nfd, MAGIC_TMPFS, "fd:/dev/null");
	close(nfd);

	/* 错误路径：EBADF / EFAULT */
	struct statfs st;
	errno = 0;
	if (fstatfs(999, &st) != -1 || errno != EBADF) {
		fprintf(stderr, "FAIL EBADF: errno=%d\n", errno);
		return 1;
	}
	errno = 0;
	if (syscall(SYS_fstatfs, 1, (void *)0x10) != -1 || errno != EFAULT) {
		fprintf(stderr, "FAIL EFAULT: errno=%d\n", errno);
		return 1;
	}
	printf("statfs_virtual: ALL PASS\n");
	return 0;
}
