/* 阻塞管道完整写入回归：大块 write/writev 跨挂起写完、非对齐尾块推进、O_NONBLOCK 对比、信号打断与读端关闭返回已写字节数。 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t got_sig = 0;

static void sig_handler(int sig)
{
	got_sig = sig;
}

static void sleep_ms(long ms)
{
	struct timespec ts;
	ts.tv_sec = ms / 1000;
	ts.tv_nsec = (ms % 1000) * 1000000L;
	nanosleep(&ts, NULL);
}

static uint8_t pattern_byte(size_t idx)
{
	return (uint8_t)((idx * 131u + 17u) & 0xffu);
}

static void fill_pattern(uint8_t *buf, size_t n, size_t base)
{
	for (size_t i = 0; i < n; i++)
		buf[i] = pattern_byte(base + i);
}

static void verify_read_all(int fd, size_t total, size_t step, const char *name)
{
	uint8_t *buf = malloc(step);
	if (!buf)
		exit(10);
	size_t got = 0;
	while (got < total) {
		size_t want = total - got;
		if (want > step)
			want = step;
		ssize_t n = read(fd, buf, want);
		if (n <= 0) {
			fprintf(stderr, "FAIL %s: read returned %zd at %zu/%zu errno=%d\n",
				name, n, got, total, errno);
			exit(1);
		}
		for (ssize_t i = 0; i < n; i++) {
			uint8_t exp = pattern_byte(got + (size_t)i);
			if (buf[i] != exp) {
				fprintf(stderr, "FAIL %s: mismatch at %zu got=0x%02x exp=0x%02x\n",
					name, got + (size_t)i, buf[i], exp);
				exit(1);
			}
		}
		got += (size_t)n;
	}
	free(buf);
}

static void wait_child_ok(pid_t pid, const char *name)
{
	int st = 0;
	if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		fprintf(stderr, "FAIL %s: child status=0x%x errno=%d\n", name, st, errno);
		exit(1);
	}
}

static void test_blocking_large_write(void)
{
	const size_t total = 256 * 1024;
	int p[2];
	if (pipe(p) != 0)
		exit(2);

	pid_t pid = fork();
	if (pid == 0) {
		close(p[0]);
		uint8_t *buf = malloc(total);
		if (!buf)
			_exit(11);
		fill_pattern(buf, total, 0);
		ssize_t n = write(p[1], buf, total);
		if (n != (ssize_t)total) {
			fprintf(stderr, "FAIL blocking_large_write: write=%zd exp=%zu errno=%d\n",
				n, total, errno);
			_exit(12);
		}
		free(buf);
		close(p[1]);
		_exit(0);
	}

	close(p[1]);
	sleep_ms(15);
	verify_read_all(p[0], total, 1377, "blocking_large_write");
	close(p[0]);
	wait_child_ok(pid, "blocking_large_write");
	printf("PASS blocking_large_write\n");
}

static void test_blocking_large_writev(void)
{
	const size_t part = 50 * 1024;
	const size_t total = part * 3;
	int p[2];
	if (pipe(p) != 0)
		exit(2);

	pid_t pid = fork();
	if (pid == 0) {
		close(p[0]);
		uint8_t *b0 = malloc(part);
		uint8_t *b1 = malloc(part);
		uint8_t *b2 = malloc(part);
		if (!b0 || !b1 || !b2)
			_exit(13);
		fill_pattern(b0, part, 0);
		fill_pattern(b1, part, part);
		fill_pattern(b2, part, part * 2);
		struct iovec iov[3] = {
			{ .iov_base = b0, .iov_len = part },
			{ .iov_base = b1, .iov_len = part },
			{ .iov_base = b2, .iov_len = part },
		};
		ssize_t n = writev(p[1], iov, 3);
		if (n != (ssize_t)total) {
			fprintf(stderr, "FAIL blocking_large_writev: writev=%zd exp=%zu errno=%d\n",
				n, total, errno);
			_exit(14);
		}
		free(b0); free(b1); free(b2);
		close(p[1]);
		_exit(0);
	}

	close(p[1]);
	sleep_ms(15);
	verify_read_all(p[0], total, 4099, "blocking_large_writev");
	close(p[0]);
	wait_child_ok(pid, "blocking_large_writev");
	printf("PASS blocking_large_writev\n");
}

static void test_large_write_small_tail_progress(void)
{
	const size_t total = 66000;
	int p[2];
	if (pipe(p) != 0)
		exit(2);

	pid_t pid = fork();
	if (pid == 0) {
		close(p[0]);
		uint8_t *buf = malloc(total);
		if (!buf)
			_exit(15);
		fill_pattern(buf, total, 0);
		ssize_t n = write(p[1], buf, total);
		if (n != (ssize_t)total) {
			fprintf(stderr, "FAIL small_tail: write=%zd exp=%zu\n", n, total);
			_exit(16);
		}
		free(buf);
		close(p[1]);
		_exit(0);
	}

	close(p[1]);
	sleep_ms(10);
	verify_read_all(p[0], total, 256, "small_tail_progress");
	close(p[0]);
	wait_child_ok(pid, "small_tail_progress");
	printf("PASS small_tail_progress\n");
}

static void test_nonblock_partial_write(void)
{
	const size_t total = 128 * 1024;
	int p[2];
	if (pipe2(p, O_NONBLOCK) != 0)
		exit(2);
	uint8_t *buf = malloc(total);
	if (!buf)
		exit(17);
	fill_pattern(buf, total, 0);
	ssize_t n = write(p[1], buf, total);
	if (n <= 0 || n >= (ssize_t)total) {
		fprintf(stderr, "FAIL nonblock_partial: write=%zd\n", n);
		exit(1);
	}
	errno = 0;
	ssize_t n2 = write(p[1], buf, 4096);
	if (n2 != -1 || errno != EAGAIN) {
		fprintf(stderr, "FAIL nonblock_full: write=%zd errno=%d\n", n2, errno);
		exit(1);
	}
	verify_read_all(p[0], (size_t)n, 4096, "nonblock_partial");
	free(buf);
	close(p[0]);
	close(p[1]);
	printf("PASS nonblock_partial_write\n");
}

static void test_signal_interrupt_after_partial(int sa_flags, const char *name)
{
	const size_t total = 192 * 1024;
	int p[2], res[2];
	if (pipe(p) != 0 || pipe(res) != 0)
		exit(2);

	pid_t pid = fork();
	if (pid == 0) {
		close(p[0]);
		close(res[0]);
		struct sigaction sa;
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = sig_handler;
		sa.sa_flags = sa_flags;
		if (sigaction(SIGUSR1, &sa, NULL) != 0)
			_exit(20);
		uint8_t *buf = malloc(total);
		if (!buf)
			_exit(21);
		fill_pattern(buf, total, 0);
		got_sig = 0;
		ssize_t n = write(p[1], buf, total);
		int saved_errno = errno;
		int out[2] = { (int)n, (int)got_sig };
		if (n <= 0 || n >= (ssize_t)total || got_sig != SIGUSR1) {
			fprintf(stderr, "FAIL %s: write=%zd errno=%d sig=%d\n",
				name, n, saved_errno, (int)got_sig);
			_exit(22);
		}
		write(res[1], out, sizeof(out));
		free(buf);
		close(p[1]);
		close(res[1]);
		_exit(0);
	}

	close(p[1]);
	close(res[1]);
	sleep_ms(25);
	kill(pid, SIGUSR1);
	int out[2] = {0, 0};
	if (read(res[0], out, sizeof(out)) != (ssize_t)sizeof(out)) {
		fprintf(stderr, "FAIL %s: missing child result\n", name);
		exit(1);
	}
	verify_read_all(p[0], (size_t)out[0], 4096, name);
	close(p[0]);
	close(res[0]);
	wait_child_ok(pid, name);
	printf("PASS %s (partial=%d)\n", name, out[0]);
}

static void test_broken_pipe_after_partial(void)
{
	const size_t total = 192 * 1024;
	int p[2];
	if (pipe(p) != 0)
		exit(2);

	/* 场景 A：忽略 SIGPIPE，中途读端关闭应返回已写字节数，后续写返回 EPIPE。 */
	pid_t pid = fork();
	if (pid == 0) {
		close(p[0]);
		signal(SIGPIPE, SIG_IGN);
		uint8_t *buf = malloc(total);
		if (!buf)
			_exit(30);
		fill_pattern(buf, total, 0);
		ssize_t n = write(p[1], buf, total);
		if (n <= 0 || n >= (ssize_t)total) {
			fprintf(stderr, "FAIL broken_ign: write=%zd errno=%d\n", n, errno);
			_exit(31);
		}
		errno = 0;
		ssize_t n2 = write(p[1], buf, 16);
		if (n2 != -1 || errno != EPIPE) {
			fprintf(stderr, "FAIL broken_ign second: write=%zd errno=%d\n", n2, errno);
			_exit(32);
		}
		free(buf);
		close(p[1]);
		_exit(0);
	}

	close(p[1]);
	sleep_ms(25);
	close(p[0]);
	wait_child_ok(pid, "broken_pipe_ign");

	/* 场景 B：默认 SIGPIPE，中途读端关闭应触发 SIGPIPE 终止写者。 */
	if (pipe(p) != 0)
		exit(2);
	pid = fork();
	if (pid == 0) {
		close(p[0]);
		signal(SIGPIPE, SIG_DFL);
		uint8_t *buf = malloc(total);
		if (!buf)
			_exit(33);
		fill_pattern(buf, total, 0);
		(void)write(p[1], buf, total);
		_exit(34);
	}

	close(p[1]);
	sleep_ms(25);
	close(p[0]);
	int st = 0;
	if (waitpid(pid, &st, 0) != pid || !WIFSIGNALED(st) || WTERMSIG(st) != SIGPIPE) {
		fprintf(stderr, "FAIL broken_pipe_dfl: status=0x%x\n", st);
		exit(1);
	}
	printf("PASS broken_pipe_after_partial\n");
}

static void test_atomic_small_write(void)
{
	int p[2];
	if (pipe(p) != 0)
		exit(2);
	int cap = fcntl(p[1], F_GETPIPE_SZ);
	if (cap < 4096)
		cap = 65536;
	size_t prefill = (size_t)cap - 1000;
	uint8_t *fill = calloc(1, prefill);
	if (!fill)
		exit(40);
	if (write(p[1], fill, prefill) != (ssize_t)prefill)
		exit(41);
	free(fill);

	pid_t pid = fork();
	if (pid == 0) {
		close(p[0]);
		uint8_t msg[2000];
		fill_pattern(msg, sizeof(msg), 0);
		if (write(p[1], msg, sizeof(msg)) != (ssize_t)sizeof(msg))
			_exit(42);
		close(p[1]);
		_exit(0);
	}

	close(p[1]);
	sleep_ms(15);
	uint8_t *drain = malloc(prefill);
	if (!drain)
		exit(43);
	size_t got = 0;
	while (got < prefill) {
		ssize_t n = read(p[0], drain, prefill - got);
		if (n <= 0)
			exit(44);
		got += (size_t)n;
	}
	free(drain);
	verify_read_all(p[0], 2000, 2000, "atomic_small_write");
	close(p[0]);
	wait_child_ok(pid, "atomic_small_write");
	printf("PASS atomic_small_write\n");
}

int main(void)
{
	test_blocking_large_write();
	test_blocking_large_writev();
	test_large_write_small_tail_progress();
	test_nonblock_partial_write();
	test_signal_interrupt_after_partial(0, "signal_interrupt_no_restart");
	test_signal_interrupt_after_partial(SA_RESTART, "signal_interrupt_sa_restart");
	test_broken_pipe_after_partial();
	test_atomic_small_write();
	printf("pipe_write: ALL PASS\n");
	return 0;
}
