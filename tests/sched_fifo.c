/* SCHED_FIFO 调度策略回归：无时间片续跑、sched_yield 轮转、高优抢占保队首、低优唤醒不轮转、SCHED_RR 对比与 sched_rr_get_interval。 */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct shared_state {
	volatile int count;
	volatile int events[32];
};

static struct shared_state *sh;

static void record_event(int v)
{
	int i = __atomic_fetch_add(&sh->count, 1, __ATOMIC_SEQ_CST);
	if (i < 32)
		sh->events[i] = v;
}

static uint64_t now_ns(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		_exit(99);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void spin_ms(uint64_t ms)
{
	uint64_t end = now_ns() + ms * 1000000ULL;
	while (now_ns() < end)
		__asm__ volatile("" ::: "memory");
}

static void sleep_ms(uint64_t ms)
{
	struct timespec ts;
	ts.tv_sec = (time_t)(ms / 1000);
	ts.tv_nsec = (long)((ms % 1000) * 1000000ULL);
	nanosleep(&ts, NULL);
}

static void set_policy(int policy, int prio)
{
	struct sched_param sp;
	memset(&sp, 0, sizeof(sp));
	sp.sched_priority = prio;
	if (syscall(SYS_sched_setscheduler, 0, policy, &sp) != 0) {
		perror("sched_setscheduler");
		_exit(98);
	}
}

static void fail_seq(const char *name, const int *exp, int exp_n)
{
	fprintf(stderr, "FAIL %s: count=%d got=[", name, sh->count);
	for (int i = 0; i < sh->count && i < 32; i++)
		fprintf(stderr, "%s%d", i ? "," : "", sh->events[i]);
	fprintf(stderr, "] exp=[");
	for (int i = 0; i < exp_n; i++)
		fprintf(stderr, "%s%d", i ? "," : "", exp[i]);
	fprintf(stderr, "]\n");
	exit(1);
}

static void check_seq(const char *name, const int *exp, int exp_n)
{
	if (sh->count != exp_n)
		fail_seq(name, exp, exp_n);
	for (int i = 0; i < exp_n; i++) {
		if (sh->events[i] != exp[i])
			fail_seq(name, exp, exp_n);
	}
	printf("PASS %s\n", name);
}

static void reset_sh(void)
{
	sh->count = 0;
	for (int i = 0; i < 32; i++)
		sh->events[i] = 0;
}

static void wait_all(int n)
{
	for (int i = 0; i < n; i++) {
		int status = 0;
		if (waitpid(-1, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
			fprintf(stderr, "FAIL waitpid status=0x%x errno=%d\n", status, errno);
			exit(1);
		}
	}
}

static void test_rr_interval(void)
{
	struct timespec ts;

	set_policy(SCHED_FIFO, 10);
	ts.tv_sec = 7;
	ts.tv_nsec = 7;
	if (syscall(SYS_sched_rr_get_interval, 0, &ts) != 0 || ts.tv_sec != 0 || ts.tv_nsec != 0) {
		fprintf(stderr, "FAIL interval FIFO: sec=%ld nsec=%ld\n",
			(long)ts.tv_sec, (long)ts.tv_nsec);
		exit(1);
	}

	set_policy(SCHED_RR, 10);
	memset(&ts, 0, sizeof(ts));
	if (syscall(SYS_sched_rr_get_interval, 0, &ts) != 0 || ts.tv_sec != 0 || ts.tv_nsec <= 0) {
		fprintf(stderr, "FAIL interval RR: sec=%ld nsec=%ld\n",
			(long)ts.tv_sec, (long)ts.tv_nsec);
		exit(1);
	}

	set_policy(SCHED_OTHER, 0);
	memset(&ts, 0, sizeof(ts));
	if (syscall(SYS_sched_rr_get_interval, 0, &ts) != 0 || ts.tv_sec != 0 || ts.tv_nsec <= 0) {
		fprintf(stderr, "FAIL interval OTHER: sec=%ld nsec=%ld\n",
			(long)ts.tv_sec, (long)ts.tv_nsec);
		exit(1);
	}

	printf("PASS rr_interval\n");
}

static void test_fifo_no_timeslice_rotation(void)
{
	int rdy[2], go_a[2], go_b[2];
	char b;
	reset_sh();
	set_policy(SCHED_FIFO, 30);
	if (pipe(rdy) || pipe(go_a) || pipe(go_b))
		exit(2);

	if (fork() == 0) {
		set_policy(SCHED_FIFO, 10);
		write(rdy[1], "a", 1);
		read(go_a[0], &b, 1);
		record_event(1);
		spin_ms(40);
		record_event(2);
		_exit(0);
	}
	if (fork() == 0) {
		set_policy(SCHED_FIFO, 10);
		write(rdy[1], "b", 1);
		read(go_b[0], &b, 1);
		record_event(3);
		_exit(0);
	}

	read(rdy[0], &b, 1);
	read(rdy[0], &b, 1);
	write(go_a[1], "1", 1);
	write(go_b[1], "1", 1);
	wait_all(2);

	close(rdy[0]); close(rdy[1]);
	close(go_a[0]); close(go_a[1]);
	close(go_b[0]); close(go_b[1]);

	const int exp[] = {1, 2, 3};
	check_seq("fifo_no_timeslice_rotation", exp, 3);
}

static void test_fifo_yield_rotates(void)
{
	int rdy[2], go_a[2], go_b[2];
	char b;
	reset_sh();
	set_policy(SCHED_FIFO, 30);
	if (pipe(rdy) || pipe(go_a) || pipe(go_b))
		exit(2);

	if (fork() == 0) {
		set_policy(SCHED_FIFO, 10);
		write(rdy[1], "a", 1);
		read(go_a[0], &b, 1);
		record_event(1);
		sched_yield();
		record_event(3);
		_exit(0);
	}
	if (fork() == 0) {
		set_policy(SCHED_FIFO, 10);
		write(rdy[1], "b", 1);
		read(go_b[0], &b, 1);
		record_event(2);
		sched_yield();
		record_event(4);
		_exit(0);
	}

	read(rdy[0], &b, 1);
	read(rdy[0], &b, 1);
	write(go_a[1], "1", 1);
	write(go_b[1], "1", 1);
	wait_all(2);

	close(rdy[0]); close(rdy[1]);
	close(go_a[0]); close(go_a[1]);
	close(go_b[0]); close(go_b[1]);

	const int exp[] = {1, 2, 3, 4};
	check_seq("fifo_yield_rotates", exp, 4);
}

static void test_fifo_preempt_stays_head(void)
{
	int rdy[2], go_a[2], go_b[2], go_h[2];
	char b;
	reset_sh();
	set_policy(SCHED_FIFO, 30);
	if (pipe(rdy) || pipe(go_a) || pipe(go_b) || pipe(go_h))
		exit(2);

	if (fork() == 0) {
		set_policy(SCHED_FIFO, 10);
		write(rdy[1], "a", 1);
		read(go_a[0], &b, 1);
		record_event(1);
		spin_ms(45);
		record_event(2);
		_exit(0);
	}
	if (fork() == 0) {
		set_policy(SCHED_FIFO, 10);
		write(rdy[1], "b", 1);
		read(go_b[0], &b, 1);
		record_event(3);
		_exit(0);
	}
	if (fork() == 0) {
		set_policy(SCHED_FIFO, 20);
		write(rdy[1], "h", 1);
		read(go_h[0], &b, 1);
		sleep_ms(15);
		record_event(9);
		_exit(0);
	}

	read(rdy[0], &b, 1);
	read(rdy[0], &b, 1);
	read(rdy[0], &b, 1);
	write(go_h[1], "1", 1);
	write(go_a[1], "1", 1);
	write(go_b[1], "1", 1);
	wait_all(3);

	close(rdy[0]); close(rdy[1]);
	close(go_a[0]); close(go_a[1]);
	close(go_b[0]); close(go_b[1]);
	close(go_h[0]); close(go_h[1]);

	const int exp[] = {1, 9, 2, 3};
	check_seq("fifo_preempt_stays_head", exp, 4);
}

static void test_fifo_lower_wake_no_rotate(void)
{
	int rdy[2], go_a[2], go_b[2], go_l[2];
	char b;
	reset_sh();
	set_policy(SCHED_FIFO, 30);
	if (pipe(rdy) || pipe(go_a) || pipe(go_b) || pipe(go_l))
		exit(2);

	if (fork() == 0) {
		set_policy(SCHED_FIFO, 10);
		write(rdy[1], "a", 1);
		read(go_a[0], &b, 1);
		record_event(1);
		spin_ms(40);
		record_event(2);
		_exit(0);
	}
	if (fork() == 0) {
		set_policy(SCHED_FIFO, 10);
		write(rdy[1], "b", 1);
		read(go_b[0], &b, 1);
		record_event(3);
		_exit(0);
	}
	if (fork() == 0) {
		set_policy(SCHED_OTHER, 0);
		write(rdy[1], "l", 1);
		read(go_l[0], &b, 1);
		sleep_ms(10);
		record_event(8);
		_exit(0);
	}

	read(rdy[0], &b, 1);
	read(rdy[0], &b, 1);
	read(rdy[0], &b, 1);
	write(go_l[1], "1", 1);
	/* 让低优子进程先进入 nanosleep，再唤醒 A 和 B。 */
	sleep_ms(5);
	write(go_a[1], "1", 1);
	write(go_b[1], "1", 1);
	wait_all(3);

	close(rdy[0]); close(rdy[1]);
	close(go_a[0]); close(go_a[1]);
	close(go_b[0]); close(go_b[1]);
	close(go_l[0]); close(go_l[1]);

	const int exp[] = {1, 2, 3, 8};
	check_seq("fifo_lower_wake_no_rotate", exp, 4);
}

static void test_rr_rotates(void)
{
	int rdy[2], go_a[2], go_b[2];
	char b;
	reset_sh();
	set_policy(SCHED_FIFO, 30);
	if (pipe(rdy) || pipe(go_a) || pipe(go_b))
		exit(2);

	if (fork() == 0) {
		set_policy(SCHED_RR, 10);
		write(rdy[1], "a", 1);
		read(go_a[0], &b, 1);
		record_event(1);
		spin_ms(35);
		record_event(2);
		_exit(0);
	}
	if (fork() == 0) {
		set_policy(SCHED_RR, 10);
		write(rdy[1], "b", 1);
		read(go_b[0], &b, 1);
		record_event(3);
		_exit(0);
	}

	read(rdy[0], &b, 1);
	read(rdy[0], &b, 1);
	write(go_a[1], "1", 1);
	write(go_b[1], "1", 1);
	wait_all(2);

	close(rdy[0]); close(rdy[1]);
	close(go_a[0]); close(go_a[1]);
	close(go_b[0]); close(go_b[1]);

	const int exp[] = {1, 3, 2};
	check_seq("rr_rotates", exp, 3);
}

static void test_fifo_to_rr_switch(void)
{
	int rdy[2], go_a[2], go_b[2];
	char b;
	reset_sh();
	set_policy(SCHED_FIFO, 30);
	if (pipe(rdy) || pipe(go_a) || pipe(go_b))
		exit(2);

	if (fork() == 0) {
		set_policy(SCHED_FIFO, 10);
		write(rdy[1], "a", 1);
		read(go_a[0], &b, 1);
		record_event(1);
		spin_ms(25);
		record_event(2);
		set_policy(SCHED_RR, 10);
		spin_ms(30);
		record_event(4);
		_exit(0);
	}
	if (fork() == 0) {
		set_policy(SCHED_RR, 10);
		write(rdy[1], "b", 1);
		read(go_b[0], &b, 1);
		record_event(3);
		_exit(0);
	}

	read(rdy[0], &b, 1);
	read(rdy[0], &b, 1);
	write(go_a[1], "1", 1);
	write(go_b[1], "1", 1);
	wait_all(2);

	close(rdy[0]); close(rdy[1]);
	close(go_a[0]); close(go_a[1]);
	close(go_b[0]); close(go_b[1]);

	const int exp[] = {1, 2, 3, 4};
	check_seq("fifo_to_rr_switch", exp, 4);
}

int main(void)
{
	sh = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (sh == MAP_FAILED) {
		perror("mmap");
		return 1;
	}

	test_rr_interval();
	test_fifo_no_timeslice_rotation();
	test_fifo_yield_rotates();
	test_fifo_preempt_stays_head();
	test_fifo_lower_wake_no_rotate();
	test_rr_rotates();
	test_fifo_to_rr_switch();

	printf("sched_fifo: ALL PASS\n");
	return 0;
}
