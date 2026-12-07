#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>

#define SYS_MDBG_CALL 573

struct mdbg_rw_args {
    uint64_t cmd;
    uint64_t pid;
    uint64_t addr;
    uint64_t data;
    uint64_t len;
};

int proc_read_mem(int pid, uint64_t addr, void *buf, size_t len) {
    struct mdbg_rw_args args = { 1, (uint64_t)pid, addr, (uint64_t)buf, len };
    return syscall(SYS_MDBG_CALL, 1, &args);
}

int proc_write_mem(int pid, uint64_t addr, const void *buf, size_t len) {
    struct mdbg_rw_args args = { 2, (uint64_t)pid, addr, (uint64_t)buf, len };
    return syscall(SYS_MDBG_CALL, 1, &args);
}

int find_pid_by_name(const char *target_name, FILE *log) {
    int mib[4] = { 1, 14, 8, 0 };
    size_t size = 0;
    if (sysctl(mib, 4, NULL, &size, NULL, 0) < 0) return -1;

    uint8_t *buf = (uint8_t *)malloc(size);
    if (!buf) return -1;

    if (sysctl(mib, 4, buf, &size, NULL, 0) < 0) {
        free(buf);
        return -1;
    }

    int found_pid = -1;
    size_t offset = 0;
    while (offset < size) {
        int struct_size = *(int *)(buf + offset);
        if (struct_size <= 0) break;

        int pid = *(int *)(buf + offset + 0x48);
        char *comm = (char *)(buf + offset + 0x1bf);

        if (strstr(comm, target_name) != NULL) {
            fprintf(log, "[INFO] Found %s (PID: %d)\n", comm, pid);
            found_pid = pid;
            break;
        }
        offset += struct_size;
    }

    free(buf);
    return found_pid;
}

// فحص مناطق الذاكرة للعملية للبحث عن libSceAvSetting أو عناوين صالحة للقراءة
void dump_vmmap_matches(int pid, FILE *log) {
    // KERN_PROC_VMMAP = 28
    int mib[4] = { 1, 14, 28, pid };
    size_t size = 0;
    if (sysctl(mib, 4, NULL, &size, NULL, 0) < 0 || size == 0) {
        fprintf(log, "[WARN] vmmap unavailable for PID %d\n", pid);
        return;
    }

    uint8_t *buf = (uint8_t *)malloc(size);
    if (!buf) return;

    if (sysctl(mib, 4, buf, &size, NULL, 0) < 0) {
        free(buf);
        return;
    }

    // في FreeBSD/PS5 kinfo_vmentry حجمها عادة 0x488 (1160) أو متغير حسب kve_structsize
    size_t pos = 0;
    int count = 0;
    while (pos + sizeof(int) <= size && count < 200) {
        int kve_size = *(int *)(buf + pos);
        if (kve_size <= 0 || pos + (size_t)kve_size > size) break;

        uint64_t start = *(uint64_t *)(buf + pos + 0x08);
        uint64_t end   = *(uint64_t *)(buf + pos + 0x10);
        char *path = (char *)(buf + pos + 0x148);

        if (strstr(path, "AvSetting") != NULL || strstr(path, "avsetting") != NULL) {
            fprintf(log, "[MAP] %s : 0x%llx - 0x%llx\n", path,
                    (unsigned long long)start, (unsigned long long)end);
            count++;
        }
        pos += (size_t)kve_size;
    }
    if (count == 0) {
        fprintf(log, "[INFO] No AvSetting path string in vmmap entries.\n");
    }
    free(buf);
}

void test_target(const char *proc_name, FILE *log) {
    fprintf(log, "\n--- Target: %s ---\n", proc_name);
    int pid = find_pid_by_name(proc_name, log);
    if (pid < 0) {
        fprintf(log, "[FAIL] %s not found\n", proc_name);
        return;
    }

    dump_vmmap_matches(pid, log);

    // تجربة العنوان المصحح من الدامب: 0x826d59ed8 (الفرق عن 0x826c5e000 هو 0xfbed8)
    uint64_t candidates[2] = { 0x826d59ed8ULL, 0x826d5fed8ULL };
    uint8_t buf[8] = {0};

    for (int i = 0; i < 2; i++) {
        memset(buf, 0, sizeof(buf));
        int r = proc_read_mem(pid, candidates[i], buf, sizeof(buf));
        fprintf(log, "[TRY %d] addr=0x%llx -> ret=%d | bytes: %02X %02X %02X %02X %02X %02X %02X %02X\n",
                i, (unsigned long long)candidates[i], r,
                buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7]);
    }
    fflush(log);
}

int main(void) {
    FILE *log = fopen("/data/av_log.txt", "w");
    if (!log) return -1;

    fprintf(log, "=== AvSetting Address & Read Probe ===\n");
    test_target("SceShellCore", log);
    test_target("SceShellUI", log);
    fprintf(log, "\n=== Done ===\n");
    fclose(log);
    return 0;
}
