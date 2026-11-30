/* rt_sigpending(2) 回归：校验 sigsetsize <= 8 部分回写、页边界不越界写、sigsetsize > 8 返回 EINVAL 及 EFAULT。 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static int raw_rt_sigpending(void *set, size_t sigsetsize)
{
	return (int)syscall(SYS_rt_sigpending, set, sigsetsize);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);

	/* 屏蔽 SIGUSR1(10) 与 SIGRTMIN+5(37) 并挂起 */
	uint64_t mask = (1ULL << (SIGUSR1 - 1)) | (1ULL << (37 - 1));
	if (syscall(SYS_rt_sigprocmask, SIG_BLOCK, &mask, NULL, 8) != 0) {
		perror("rt_sigprocmask");
		return 1;
	}
	if (kill(getpid(), SIGUSR1) != 0 || kill(getpid(), 37) != 0) {
		perror("kill");
		return 1;
	}

	/* 1. sigsetsize == 8：高低字节均正确回写 */
	uint64_t full = 0;
	if (raw_rt_sigpending(&full, 8) != 0 || (full & mask) != mask) {
		fprintf(stderr, "FAIL size=8: full=0x%llx exp_mask=0x%llx errno=%d\n",
			(unsigned long long)full, (unsigned long long)mask, errno);
		return 1;
	}
	printf("PASS size=8\n");

	/* 2. sigsetsize == 4：仅回写低 4 字节，不破坏后续哨兵 */
	uint8_t buf[8];
	memset(buf, 0xa5, sizeof(buf));
	if (raw_rt_sigpending(buf, 4) != 0) {
		fprintf(stderr, "FAIL size=4: errno=%d\n", errno);
		return 1;
	}
	uint32_t lo = 0;
	memcpy(&lo, buf, 4);
	if ((lo & (1u << (SIGUSR1 - 1))) == 0) {
		fprintf(stderr, "FAIL size=4: SIGUSR1 missing lo=0x%x\n", lo);
		return 1;
	}
	for (int i = 4; i < 8; i++) {
		if (buf[i] != 0xa5) {
			fprintf(stderr, "FAIL size=4: sentinel corrupted at %d = 0x%02x\n", i, buf[i]);
			return 1;
		}
	}
	printf("PASS size=4\n");

	/* 3. sigsetsize == 4 紧贴未映射页尾：不越界触发 EFAULT */
	uint8_t *pages = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (pages == MAP_FAILED) {
		perror("mmap");
		return 1;
	}
	if (munmap(pages + 4096, 4096) != 0) {
		perror("munmap");
		return 1;
	}
	if (raw_rt_sigpending(pages + 4092, 4) != 0) {
		fprintf(stderr, "FAIL page-edge size=4: errno=%d\n", errno);
		return 1;
	}
	errno = 0;
	if (raw_rt_sigpending(pages + 4092, 8) != -1 || errno != EFAULT) {
		fprintf(stderr, "FAIL page-edge size=8: expected EFAULT got errno=%d\n", errno);
		return 1;
	}
	munmap(pages, 4096);
	printf("PASS page-edge\n");

	/* 4. sigsetsize == 0：有效地址成功且不写内存，内核地址返回 EFAULT */
	memset(buf, 0x5a, sizeof(buf));
	if (raw_rt_sigpending(buf, 0) != 0 || buf[0] != 0x5a) {
		fprintf(stderr, "FAIL size=0: errno=%d buf[0]=0x%02x\n", errno, buf[0]);
		return 1;
	}
	errno = 0;
	if (raw_rt_sigpending((void *)(uintptr_t)0xffffffffffffffffULL, 0) != -1 || errno != EFAULT) {
		fprintf(stderr, "FAIL size=0 kernel ptr: errno=%d\n", errno);
		return 1;
	}
	printf("PASS size=0\n");

	/* 5. sigsetsize > 8：返回 EINVAL */
	size_t bad_sizes[] = {9, 16, 128, (size_t)-1};
	for (size_t i = 0; i < sizeof(bad_sizes) / sizeof(bad_sizes[0]); i++) {
		errno = 0;
		if (raw_rt_sigpending(&full, bad_sizes[i]) != -1 || errno != EINVAL) {
			fprintf(stderr, "FAIL size=%zu: expected EINVAL got errno=%d\n",
				bad_sizes[i], errno);
			return 1;
		}
	}
	printf("PASS size>8 EINVAL\n");

	/* 6. 非法用户指针返回 EFAULT */
	errno = 0;
	if (raw_rt_sigpending((void *)0x10, 8) != -1 || errno != EFAULT) {
		fprintf(stderr, "FAIL EFAULT: errno=%d\n", errno);
		return 1;
	}
	printf("PASS EFAULT\n");

	printf("sigpending_test: ALL PASS\n");
	return 0;
}
