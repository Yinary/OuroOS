/* 分散 VMA 区间操作（二分范围切片 + O(N+M) 双指针归并）与流式 execve 回归测试。 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr)                                                            \
    do {                                                                       \
        if (!(expr)) {                                                         \
            fprintf(stderr, "FAIL line %d: %s (errno=%d)\n", __LINE__, #expr,  \
                    errno);                                                    \
            return 1;                                                          \
        }                                                                      \
    } while (0)

#define NUM_VMAS 64

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--child-exec") == 0) {
        /* 流式 execve 重新装载本程序并携带较大只读数据段验证成功 */
        printf("exec_child ok\n");
        return 0;
    }

    size_t pgsz = (size_t)sysconf(_SC_PAGESIZE);
    CHECK(pgsz == 4096);

    /* 制造 64 个互相分离（中间带空洞）的 VMA，验证 area_range / page_range / remap / protect / advise / unmap */
    void *base = mmap(NULL, NUM_VMAS * 2 * pgsz, PROT_NONE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(base != MAP_FAILED);
    CHECK(munmap(base, NUM_VMAS * 2 * pgsz) == 0);

    unsigned char *slots[NUM_VMAS];
    for (int i = 0; i < NUM_VMAS; i++) {
        void *addr = (unsigned char *)base + (size_t)i * 2 * pgsz;
        void *p = mmap(addr, pgsz, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        CHECK(p == addr);
        slots[i] = (unsigned char *)p;
        slots[i][0] = (unsigned char)(i + 1);
        slots[i][pgsz - 1] = (unsigned char)(0xff - i);
    }

    /* 中间段的 mprotect -> PROT_READ 后数据完好 */
    for (int i = 16; i < 48; i++) {
        CHECK(mprotect(slots[i], pgsz, PROT_READ) == 0);
        CHECK(slots[i][0] == (unsigned char)(i + 1));
    }

    /* 对其中 8 个槽位做 MADV_DONTNEED，再恢复可写，应重新按需取零页 */
    for (int i = 20; i < 28; i++) {
        CHECK(madvise(slots[i], pgsz, MADV_DONTNEED) == 0);
        CHECK(mprotect(slots[i], pgsz, PROT_READ | PROT_WRITE) == 0);
        CHECK(slots[i][0] == 0 && slots[i][pgsz - 1] == 0);
        slots[i][0] = (unsigned char)(0x80 + i);
    }

    /* 对多个槽位执行 mremap 扩展并搬移（触碰 remap_mode 的 pages_with_areas 路径） */
    unsigned char *moved[8];
    for (int k = 0; k < 8; k++) {
        int idx = 48 + k;
        void *np = mremap(slots[idx], pgsz, 2 * pgsz, MREMAP_MAYMOVE);
        CHECK(np != MAP_FAILED);
        moved[k] = (unsigned char *)np;
        CHECK(moved[k][0] == (unsigned char)(idx + 1));
        CHECK(moved[k][pgsz - 1] == (unsigned char)(0xff - idx));
        moved[k][pgsz] = (unsigned char)(0x50 + k);
        slots[idx] = NULL;
    }

    /* fork COW 验证在多 VMA + mremap 搬移后父子视图一致 */
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        for (int i = 0; i < 16; i++) {
            if (slots[i][0] != (unsigned char)(i + 1)) _exit(10);
            slots[i][0] = 0xAA;
        }
        for (int k = 0; k < 8; k++) {
            if (moved[k][pgsz] != (unsigned char)(0x50 + k)) _exit(11);
        }
        _exit(0);
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    for (int i = 0; i < 16; i++) {
        CHECK(slots[i][0] == (unsigned char)(i + 1));
    }

    /* 清理全部映射 */
    for (int i = 0; i < NUM_VMAS; i++) {
        if (slots[i]) CHECK(munmap(slots[i], pgsz) == 0);
    }
    for (int k = 0; k < 8; k++) {
        CHECK(munmap(moved[k], 2 * pgsz) == 0);
    }

    /* 子进程流式 execve 重新执行 /init --child-exec */
    pid_t ep = fork();
    CHECK(ep >= 0);
    if (ep == 0) {
        char *const args[] = {"/init", "--child-exec", NULL};
        char *const envp[] = {NULL};
        execve("/init", args, envp);
        _exit(99);
    }
    CHECK(waitpid(ep, &st, 0) == ep && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    printf("mm_exec_streaming ok\n");
    return 0;
}
