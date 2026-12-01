/* sysinfo(179) sharedram/loads 与 RTC 软件闹钟 ioctl 定向测试。 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/rtc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/sysinfo.h>
#include <unistd.h>

#define CHECK(expr)                                                            \
    do {                                                                       \
        if (!(expr)) {                                                         \
            fprintf(stderr, "FAIL line %d: %s (errno=%d)\n", __LINE__, #expr,  \
                    errno);                                                    \
            return 1;                                                          \
        }                                                                      \
    } while (0)

static int test_sysinfo_telemetry(void) {
    struct sysinfo before;
    memset(&before, 0, sizeof(before));
    CHECK(sysinfo(&before) == 0);
    CHECK(before.mem_unit == 1024);
    CHECK(before.totalram > 0 && before.freeram > 0);
    CHECK(before.procs >= 1);
    CHECK(before.loads[0] >= (1UL << 16));
    CHECK(before.loads[1] == before.loads[0]);
    CHECK(before.loads[2] == before.loads[0]);

    /* 分配并触碰 64 KiB System V 共享内存段，验证 sharedram 准确反映增量 */
    const size_t sz = 64 * 1024;
    int shmid = shmget(IPC_PRIVATE, sz, IPC_CREAT | 0600);
    CHECK(shmid >= 0);
    unsigned char *ptr = (unsigned char *)shmat(shmid, NULL, 0);
    CHECK(ptr != (void *)-1);
    for (size_t off = 0; off < sz; off += 4096) {
        ptr[off] = (unsigned char)(off >> 12);
    }

    struct sysinfo during;
    memset(&during, 0, sizeof(during));
    CHECK(sysinfo(&during) == 0);
    CHECK(during.sharedram >= before.sharedram + 64);

    CHECK(shmdt(ptr) == 0);
    CHECK(shmctl(shmid, IPC_RMID, NULL) == 0);

    struct sysinfo after;
    memset(&after, 0, sizeof(after));
    CHECK(sysinfo(&after) == 0);
    CHECK(after.sharedram == before.sharedram);
    return 0;
}

static int test_rtc_alarm(void) {
    int fd = open("/dev/rtc", O_RDONLY);
    CHECK(fd >= 0);

    struct rtc_time now;
    memset(&now, 0, sizeof(now));
    CHECK(ioctl(fd, RTC_RD_TIME, &now) == 0);
    CHECK(now.tm_year >= 70);

    /* RTC_ALM_SET / RTC_ALM_READ（仅时分秒模式） */
    struct rtc_time alm;
    memset(&alm, 0, sizeof(alm));
    alm.tm_hour = 12;
    alm.tm_min = 34;
    alm.tm_sec = 56;
    CHECK(ioctl(fd, RTC_ALM_SET, &alm) == 0);

    struct rtc_time got;
    memset(&got, 0, sizeof(got));
    CHECK(ioctl(fd, RTC_ALM_READ, &got) == 0);
    CHECK(got.tm_hour == 12 && got.tm_min == 34 && got.tm_sec == 56);

    /* RTC_AIE_ON / RTC_AIE_OFF 与 RTC_WKALM_RD */
    CHECK(ioctl(fd, RTC_AIE_ON, 0) == 0);
    struct rtc_wkalrm wk;
    memset(&wk, 0, sizeof(wk));
    CHECK(ioctl(fd, RTC_WKALM_RD, &wk) == 0);
    CHECK(wk.enabled == 1);
    CHECK(wk.time.tm_hour == 12 && wk.time.tm_min == 34 && wk.time.tm_sec == 56);

    CHECK(ioctl(fd, RTC_AIE_OFF, 0) == 0);
    CHECK(ioctl(fd, RTC_WKALM_RD, &wk) == 0);
    CHECK(wk.enabled == 0);

    /* RTC_WKALM_SET 设一个过去时间点 + enabled=1 -> pending 应为 1 */
    memset(&wk, 0, sizeof(wk));
    wk.enabled = 1;
    wk.time.tm_year = 100; /* 2000-01-01 00:00:00 UTC */
    wk.time.tm_mon = 0;
    wk.time.tm_mday = 1;
    wk.time.tm_hour = 0;
    wk.time.tm_min = 0;
    wk.time.tm_sec = 0;
    CHECK(ioctl(fd, RTC_WKALM_SET, &wk) == 0);
    struct rtc_wkalrm wk2;
    memset(&wk2, 0, sizeof(wk2));
    CHECK(ioctl(fd, RTC_WKALM_RD, &wk2) == 0);
    CHECK(wk2.enabled == 1 && wk2.pending == 1);
    CHECK(wk2.time.tm_year == 100 && wk2.time.tm_mday == 1);

    /* 非法闹钟时间返回 EINVAL */
    struct rtc_time bad;
    memset(&bad, 0, sizeof(bad));
    bad.tm_hour = 25;
    errno = 0;
    CHECK(ioctl(fd, RTC_ALM_SET, &bad) < 0 && errno == EINVAL);

    CHECK(ioctl(fd, RTC_AIE_OFF, 0) == 0);
    close(fd);
    return 0;
}

int main(void) {
    if (test_sysinfo_telemetry() != 0) return 1;
    if (test_rtc_alarm() != 0) return 2;
    printf("misc_telemetry ok\n");
    return 0;
}
