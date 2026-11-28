#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_add_key
#define __NR_add_key 217
#define __NR_request_key 218
#define __NR_keyctl 219
#endif

#define KEY_SPEC_THREAD_KEYRING -1
#define KEY_SPEC_PROCESS_KEYRING -2
#define KEY_SPEC_SESSION_KEYRING -3
#define KEY_SPEC_USER_KEYRING -4
#define KEY_SPEC_USER_SESSION_KEYRING -5

#define KEYCTL_GET_KEYRING_ID 0
#define KEYCTL_JOIN_SESSION_KEYRING 1
#define KEYCTL_UPDATE 2
#define KEYCTL_REVOKE 3
#define KEYCTL_CHOWN 4
#define KEYCTL_SETPERM 5
#define KEYCTL_DESCRIBE 6
#define KEYCTL_CLEAR 7
#define KEYCTL_LINK 8
#define KEYCTL_UNLINK 9
#define KEYCTL_SEARCH 10
#define KEYCTL_READ 11
#define KEYCTL_SET_REQKEY_KEYRING 14
#define KEYCTL_SET_TIMEOUT 15
#define KEYCTL_GET_SECURITY 17
#define KEYCTL_SESSION_TO_PARENT 18
#define KEYCTL_INVALIDATE 21
#define KEYCTL_GET_PERSISTENT 22
#define KEYCTL_RESTRICT_KEYRING 29
#define KEYCTL_MOVE 30
#define KEYCTL_CAPABILITIES 31

#define CHECK(cond, msg)                                                 \
    do {                                                                 \
        if (!(cond)) {                                                   \
            fprintf(stderr, "FAIL [%s:%d]: %s (errno=%d)\n", __FILE__,   \
                    __LINE__, msg, errno);                               \
            exit(1);                                                     \
        }                                                                \
    } while (0)

static long sys_add_key(const char *t, const char *d, const void *p, size_t l,
                        int32_t r) {
    return syscall(__NR_add_key, t, d, p, l, r);
}

static long sys_request_key(const char *t, const char *d, const char *c,
                            int32_t r) {
    return syscall(__NR_request_key, t, d, c, r);
}

static long sys_keyctl(int cmd, unsigned long a2, unsigned long a3,
                       unsigned long a4, unsigned long a5) {
    return syscall(__NR_keyctl, cmd, a2, a3, a4, a5);
}

int main(void) {
    /* 1. add_key + read + update + describe + request_key */
    long ses = sys_keyctl(KEYCTL_JOIN_SESSION_KEYRING, 0, 0, 0, 0);
    CHECK(ses > 0, "join anonymous session keyring");

    long k1 = sys_add_key("user", "alpha", "hello", 5, KEY_SPEC_SESSION_KEYRING);
    CHECK(k1 > 0, "add user key");

    char buf[128] = {0};
    long n = sys_keyctl(KEYCTL_READ, k1, (unsigned long)buf, sizeof(buf), 0);
    CHECK(n == 5 && memcmp(buf, "hello", 5) == 0, "read user key");

    CHECK(sys_keyctl(KEYCTL_UPDATE, k1, (unsigned long)"world!", 6, 0) == 0,
          "update user key");
    n = sys_keyctl(KEYCTL_READ, k1, (unsigned long)buf, sizeof(buf), 0);
    CHECK(n == 6 && memcmp(buf, "world!", 6) == 0, "read updated key");

    long rk = sys_request_key("user", "alpha", NULL, 0);
    CHECK(rk == k1, "request_key finds existing key");

    memset(buf, 0, sizeof(buf));
    n = sys_keyctl(KEYCTL_DESCRIBE, k1, (unsigned long)buf, sizeof(buf), 0);
    CHECK(n > 0 && strstr(buf, "user;") == buf && strstr(buf, ";alpha") != NULL,
          "describe user key");

    /* 2. logon key: readable must fail with EOPNOTSUPP, missing colon -> EINVAL */
    errno = 0;
    CHECK(sys_add_key("logon", "nocolon", "sec", 3, KEY_SPEC_SESSION_KEYRING) < 0 &&
              errno == EINVAL,
          "logon without colon EINVAL");
    long lk = sys_add_key("logon", "svc:tok", "sec", 3, KEY_SPEC_SESSION_KEYRING);
    CHECK(lk > 0, "add logon key");
    errno = 0;
    CHECK(sys_keyctl(KEYCTL_READ, lk, (unsigned long)buf, sizeof(buf), 0) < 0 &&
              errno == EOPNOTSUPP,
          "logon read EOPNOTSUPP");

    /* 3. sub-keyring, link, search, move, unlink, cycle check, clear */
    long ring2 = sys_add_key("keyring", "subring", NULL, 0, KEY_SPEC_SESSION_KEYRING);
    CHECK(ring2 > 0, "create sub-keyring");
    CHECK(sys_keyctl(KEYCTL_LINK, k1, ring2, 0, 0) == 0, "link k1 into ring2");

    long found = sys_keyctl(KEYCTL_SEARCH, ring2, (unsigned long)"user",
                            (unsigned long)"alpha", 0);
    CHECK(found == k1, "search k1 in ring2");

    errno = 0;
    CHECK(sys_keyctl(KEYCTL_LINK, ring2, ring2, 0, 0) < 0 && errno == EDEADLK,
          "self-link cycle EDEADLK");

    /* Small buffer KEYCTL_READ on keyring must not overflow and returns full len */
    int32_t small_ids[2] = {-1, -1};
    n = sys_keyctl(KEYCTL_READ, ring2, (unsigned long)small_ids, 4, 0);
    CHECK(n == 4 && small_ids[0] == k1 && small_ids[1] == -1,
          "keyring read respects buflen");

    long ring3 = sys_add_key("keyring", "ring3", NULL, 0, KEY_SPEC_SESSION_KEYRING);
    CHECK(ring3 > 0, "create ring3");
    CHECK(sys_keyctl(KEYCTL_MOVE, k1, ring2, ring3, 0) == 0, "move k1 ring2->ring3");
    errno = 0;
    CHECK(sys_keyctl(KEYCTL_UNLINK, k1, ring2, 0, 0) < 0 && errno == ENOENT,
          "k1 removed from ring2 after move");

    /* 4. restrict_keyring rejects subsequent links with EKEYREJECTED */
    CHECK(sys_keyctl(KEYCTL_RESTRICT_KEYRING, ring2, 0, 0, 0) == 0,
          "restrict ring2");
    errno = 0;
    CHECK(sys_keyctl(KEYCTL_LINK, k1, ring2, 0, 0) < 0 && errno == EKEYREJECTED,
          "restricted ring rejects link");

    /* 5. revoke & invalidate & permissions */
    CHECK(sys_keyctl(KEYCTL_REVOKE, lk, 0, 0, 0) == 0, "revoke logon key");
    errno = 0;
    CHECK(sys_keyctl(KEYCTL_UPDATE, lk, (unsigned long)"x", 1, 0) < 0 &&
              errno == EKEYREVOKED,
          "revoked key EKEYREVOKED");
    CHECK(sys_keyctl(KEYCTL_UNLINK, lk, KEY_SPEC_SESSION_KEYRING, 0, 0) == 0,
          "unlink revoked key succeeds");

    CHECK(sys_keyctl(KEYCTL_INVALIDATE, k1, 0, 0, 0) == 0, "invalidate k1");
    errno = 0;
    CHECK(sys_request_key("user", "alpha", NULL, 0) < 0 && errno == ENOKEY,
          "invalidated key ENOKEY");

    /* 6. persistent keyring & capabilities & session_to_parent */
    long p = sys_keyctl(KEYCTL_GET_PERSISTENT, (unsigned long)-1,
                        KEY_SPEC_SESSION_KEYRING, 0, 0);
    CHECK(p > 0, "get_persistent");

    unsigned char caps[2] = {0, 0};
    n = sys_keyctl(KEYCTL_CAPABILITIES, (unsigned long)caps, sizeof(caps), 0, 0);
    CHECK(n == 2 && (caps[0] & 0x01) != 0, "capabilities");

    /* 7. /proc/sys/kernel/keys/maxkeys readable */
    int fd = open("/proc/sys/kernel/keys/maxkeys", O_RDONLY);
    CHECK(fd >= 0, "open /proc/sys/kernel/keys/maxkeys");
    memset(buf, 0, sizeof(buf));
    CHECK(read(fd, buf, sizeof(buf) - 1) > 0 && atoi(buf) > 0, "read maxkeys");
    close(fd);

    /* 8. fork inherits session keyring, child can session_to_parent */
    pid_t child = fork();
    CHECK(child >= 0, "fork");
    if (child == 0) {
        long child_ses = sys_keyctl(KEYCTL_GET_KEYRING_ID,
                                    KEY_SPEC_SESSION_KEYRING, 0, 0, 0);
        if (child_ses != ses)
            _exit(2);
        long new_ses = sys_keyctl(KEYCTL_JOIN_SESSION_KEYRING, 0, 0, 0, 0);
        if (new_ses <= 0 || new_ses == ses)
            _exit(3);
        if (sys_keyctl(KEYCTL_SESSION_TO_PARENT, 0, 0, 0, 0) != 0)
            _exit(4);
        _exit(0);
    }
    int st = 0;
    CHECK(waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "child session_to_parent succeeded");
    long after_ses =
        sys_keyctl(KEYCTL_GET_KEYRING_ID, KEY_SPEC_SESSION_KEYRING, 0, 0, 0);
    CHECK(after_ses > 0 && after_ses != ses, "parent session updated");

    printf("keyring_test: ALL PASS\n");
    return 0;
}
