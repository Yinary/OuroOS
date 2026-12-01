/* 在独立 Ext4 根卷和 FAT 辅助盘上往返写读非扇区对齐的数据。 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static unsigned char data[32768 + 37], copy[sizeof(data)];

static int transfer(int fd, unsigned char *buf, size_t size, int writing)
{
    while (size) {
        ssize_t n = writing ? write(fd, buf, size) : read(fd, buf, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { if (!n) errno = EIO; return -1; }
        size -= n;
        buf += n;
    }
    return 0;
}

static int roundtrip(const char *name, int sync_file)
{
    int fd = open(name, O_CREAT | O_TRUNC | O_RDWR, 0600);
    if (fd < 0) return -1;
    for (unsigned i = 0; i < sizeof(data); ++i) data[i] = (i * 23 + 7) % 251;
    for (unsigned i = 0; i < 8; ++i)
        if (transfer(fd, data, sizeof(data), 1)) return -1;
    if ((sync_file && fsync(fd)) || close(fd)) return -1;
    fd = open(name, O_RDONLY);
    if (fd < 0) return -1;
    for (unsigned i = 0; i < 8; ++i)
        if (transfer(fd, copy, sizeof(copy), 0) || memcmp(copy, data, sizeof(copy))) return -1;
    return close(fd) || unlink(name) ? -1 : 0;
}

int main(void)
{
    if (roundtrip("/blk-test", 1)) { perror("root roundtrip"); return 1; }
    for (int drive = 0; drive < 2; ++drive) {
        char device[] = "/dev/vda2";
        device[7] += drive;
        if (mknod(device, S_IFBLK | 0600, makedev(254, drive * 16 + 2)) && errno != EEXIST) continue;
        if (mount(device, "/mnt", "vfat", 0, NULL)) continue;
        if (roundtrip("/mnt/verify.bin", 0) || umount("/mnt")) { perror("FAT roundtrip"); return 2; }
        return 0;
    }
    perror("mount FAT");
    return 3;
}
