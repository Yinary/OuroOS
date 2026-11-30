/* 信号发送权限校验回归：kill/tkill/tgkill/rt_sigqueueinfo/rt_tgsigqueueinfo/pidfd_send_signal 凭证、suid、SIGCONT 与 CAP_KILL。 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct cap_header {
	uint32_t version;
	int pid;
};

struct cap_data {
	uint32_t effective;
	uint32_t permitted;
	uint32_t inheritable;
};

static volatile sig_atomic_t got_usr1 = 0;

static void usr1_handler(int sig)
{
	(void)sig;
	got_usr1 = 1;
}

static void sleep_ms(long ms)
{
	struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };
	nanosleep(&ts, NULL);
}

static void wait_child_ok(pid_t pid, const char *name)
{
	int st = 0;
	if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		fprintf(stderr, "FAIL %s: child status=0x%x errno=%d\n", name, st, errno);
		exit(1);
	}
}

static void test_cross_uid_denied(void)
{
	int rdy[2], done[2];
	char b;
	if (pipe(rdy) || pipe(done))
		exit(2);

	/* 目标进程：uid=2000，独立会话（避免 SIGCONT 误放行） */
	pid_t target = fork();
	if (target == 0) {
		close(rdy[0]);
		close(done[1]);
		if (setsid() < 0 || setresuid(2000, 2000, 2000) != 0)
			_exit(10);
		signal(SIGUSR1, usr1_handler);
		write(rdy[1], "t", 1);
		read(done[0], &b, 1);
		if (got_usr1)
			_exit(11);
		_exit(0);
	}

	read(rdy[0], &b, 1);

	/* 发送者进程：uid=1000（无 CAP_KILL） */
	pid_t sender = fork();
	if (sender == 0) {
		close(rdy[0]); close(rdy[1]);
		close(done[0]); close(done[1]);
		if (setresuid(1000, 1000, 1000) != 0)
			_exit(20);

		/* 自身允许 */
		if (kill(getpid(), 0) != 0)
			_exit(21);

		/* kill / tkill / tgkill 跨用户均 EPERM */
		errno = 0;
		if (kill(target, 0) != -1 || errno != EPERM)
			_exit(22);
		errno = 0;
		if (kill(target, SIGUSR1) != -1 || errno != EPERM)
			_exit(23);
		errno = 0;
		if (kill(target, SIGCONT) != -1 || errno != EPERM)
			_exit(24);
		errno = 0;
		if (syscall(SYS_tkill, target, 0) != -1 || errno != EPERM)
			_exit(25);
		errno = 0;
		if (syscall(SYS_tgkill, target, target, SIGUSR1) != -1 || errno != EPERM)
			_exit(26);

		/* rt_sigqueueinfo / rt_tgsigqueueinfo 跨用户 EPERM */
		siginfo_t si;
		memset(&si, 0, sizeof(si));
		si.si_signo = SIGUSR1;
		si.si_code = SI_QUEUE;
		errno = 0;
		if (syscall(SYS_rt_sigqueueinfo, target, SIGUSR1, &si) != -1 || errno != EPERM)
			_exit(27);
		errno = 0;
		if (syscall(SYS_rt_tgsigqueueinfo, target, target, SIGUSR1, &si) != -1 || errno != EPERM)
			_exit(28);

		/* pidfd_send_signal 跨用户 EPERM */
		int pfd = (int)syscall(SYS_pidfd_open, target, 0);
		if (pfd < 0)
			_exit(29);
		errno = 0;
		if (syscall(SYS_pidfd_send_signal, pfd, 0, NULL, 0) != -1 || errno != EPERM)
			_exit(30);
		close(pfd);

		/* 进程组仅含无权目标：返回 EPERM */
		errno = 0;
		if (kill(-target, 0) != -1 || errno != EPERM)
			_exit(31);

		_exit(0);
	}

	wait_child_ok(sender, "cross_uid_sender");
	write(done[1], "d", 1);
	wait_child_ok(target, "cross_uid_target");
	close(rdy[0]); close(rdy[1]);
	close(done[0]); close(done[1]);
	printf("PASS cross_uid_denied\n");
}

static void test_suid_and_sigcont_rules(void)
{
	int rdy[2], done[2];
	char b;
	if (pipe(rdy) || pipe(done))
		exit(2);

	/* 目标 A：ruid=2000, euid=1000, suid=2000（同会话） */
	pid_t tgt_euid = fork();
	if (tgt_euid == 0) {
		close(rdy[0]); close(done[1]);
		if (setresuid(2000, 1000, 2000) != 0)
			_exit(40);
		write(rdy[1], "a", 1);
		read(done[0], &b, 1);
		_exit(0);
	}

	/* 目标 B：ruid=2000, euid=2000, suid=1000 */
	pid_t tgt_suid = fork();
	if (tgt_suid == 0) {
		close(rdy[0]); close(done[1]);
		if (setresuid(2000, 2000, 1000) != 0)
			_exit(41);
		write(rdy[1], "b", 1);
		read(done[0], &b, 1);
		_exit(0);
	}

	read(rdy[0], &b, 1);
	read(rdy[0], &b, 1);

	pid_t sender = fork();
	if (sender == 0) {
		close(rdy[0]); close(rdy[1]);
		close(done[0]); close(done[1]);
		if (setresuid(1000, 1000, 1000) != 0)
			_exit(42);

		/* 仅匹配 target.euid 不允许 */
		errno = 0;
		if (kill(tgt_euid, 0) != -1 || errno != EPERM)
			_exit(43);
		/* 同会话内 SIGCONT 允许 */
		if (kill(tgt_euid, SIGCONT) != 0)
			_exit(44);
		/* 匹配 target.suid 允许 */
		if (kill(tgt_suid, 0) != 0)
			_exit(45);
		_exit(0);
	}

	wait_child_ok(sender, "suid_sigcont_sender");
	write(done[1], "xx", 2);
	wait_child_ok(tgt_euid, "tgt_euid");
	wait_child_ok(tgt_suid, "tgt_suid");
	close(rdy[0]); close(rdy[1]);
	close(done[0]); close(done[1]);
	printf("PASS suid_and_sigcont_rules\n");
}

static void test_pgid_mixed_permissions(void)
{
	int rdy[2], done[2];
	char b;
	if (pipe(rdy) || pipe(done))
		exit(2);

	/* 同一进程组内放一个 uid=2000（无权）与一个 uid=1000（有权） */
	pid_t c1 = fork();
	if (c1 == 0) {
		close(rdy[0]); close(done[1]);
		if (setpgid(0, 0) != 0 || setresuid(2000, 2000, 2000) != 0)
			_exit(50);
		signal(SIGUSR1, usr1_handler);
		write(rdy[1], "1", 1);
		read(done[0], &b, 1);
		if (got_usr1)
			_exit(51);
		_exit(0);
	}
	read(rdy[0], &b, 1);

	pid_t c2 = fork();
	if (c2 == 0) {
		close(rdy[0]); close(done[1]);
		if (setpgid(0, c1) != 0 || setresuid(1000, 1000, 1000) != 0)
			_exit(52);
		signal(SIGUSR1, usr1_handler);
		write(rdy[1], "2", 1);
		for (int i = 0; i < 50 && !got_usr1; i++)
			sleep_ms(5);
		if (!got_usr1)
			_exit(53);
		_exit(0);
	}
	read(rdy[0], &b, 1);

	pid_t sender = fork();
	if (sender == 0) {
		close(rdy[0]); close(rdy[1]);
		close(done[0]); close(done[1]);
		if (setresuid(1000, 1000, 1000) != 0)
			_exit(54);
		/* 组内至少有一个获准目标：返回 0，仅向 c2 投递 */
		if (kill(-c1, SIGUSR1) != 0)
			_exit(55);
		_exit(0);
	}

	wait_child_ok(sender, "pgid_mixed_sender");
	wait_child_ok(c2, "pgid_mixed_c2");
	write(done[1], "d", 1);
	wait_child_ok(c1, "pgid_mixed_c1");
	close(rdy[0]); close(rdy[1]);
	close(done[0]); close(done[1]);
	printf("PASS pgid_mixed_permissions\n");
}

static void test_cap_kill_drop(void)
{
	int rdy[2], done[2];
	char b;
	if (pipe(rdy) || pipe(done))
		exit(2);

	pid_t target = fork();
	if (target == 0) {
		close(rdy[0]); close(done[1]);
		if (setsid() < 0 || setresuid(2000, 2000, 2000) != 0)
			_exit(60);
		write(rdy[1], "t", 1);
		read(done[0], &b, 1);
		_exit(0);
	}
	read(rdy[0], &b, 1);

	pid_t root_drop = fork();
	if (root_drop == 0) {
		close(rdy[0]); close(rdy[1]);
		close(done[0]); close(done[1]);
		/* 默认 root 有 CAP_KILL，允许 */
		if (kill(target, 0) != 0)
			_exit(61);
		/* 保留 euid=0 但经 capset 丢弃 CAP_KILL(5) 后应返回 EPERM */
		struct cap_header hdr = { .version = 0x20080522u, .pid = 0 };
		struct cap_data dat[2];
		memset(dat, 0, sizeof(dat));
		if (syscall(SYS_capget, &hdr, dat) != 0)
			_exit(62);
		dat[0].effective &= ~(1u << 5);
		if (syscall(SYS_capset, &hdr, dat) != 0)
			_exit(63);
		errno = 0;
		if (kill(target, 0) != -1 || errno != EPERM)
			_exit(64);
		_exit(0);
	}

	wait_child_ok(root_drop, "cap_kill_drop");
	write(done[1], "d", 1);
	wait_child_ok(target, "cap_kill_target");
	close(rdy[0]); close(rdy[1]);
	close(done[0]); close(done[1]);
	printf("PASS cap_kill_drop\n");
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	test_cross_uid_denied();
	test_suid_and_sigcont_rules();
	test_pgid_mixed_permissions();
	test_cap_kill_drop();
	printf("kill_permissions: ALL PASS\n");
	return 0;
}
