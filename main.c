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
    if (sysctl(mib, 4, NULL, &size, NULL, 0) < 0) {
        fprintf(log, "[ERR] sysctl size failed for %s\n", target_name);
        return -1;
    }

    uint8_t *buf = (uint8_t *)malloc(size);
    if (!buf) {
        fprintf(log, "[ERR] malloc failed\n");
        return -1;
    }

    if (sysctl(mib, 4, buf, &size, NULL, 0) < 0) {
        fprintf(log, "[ERR] sysctl dump failed for %s\n", target_name);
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
            fprintf(log, "[INFO] Found process: %s (PID: %d)\n", comm, pid);
            found_pid = pid;
            break;
        }
        offset += struct_size;
    }

    free(buf);
    return found_pid;
}

void test_target_process(const char *proc_name, uint64_t base_addr, uint64_t offset, FILE *log) {
    fprintf(log, "\n--- Target: %s ---\n", proc_name);
    int pid = find_pid_by_name(proc_name, log);
    if (pid < 0) {
        fprintf(log, "[FAIL] Process %s not found.\n", proc_name);
        fflush(log);
        return;
    }

    uint64_t target_addr = base_addr + offset;
    uint8_t orig_bytes[8] = {0};
    uint8_t expected[5]   = {0x48, 0x09, 0xC3, 0x31, 0xC0};
    uint8_t patch[5]      = {0xBB, 0x83, 0x07, 0x00, 0x00};

    fprintf(log, "[INFO] Base: 0x%llx | Offset: 0x%llx | Target: 0x%llx\n",
            (unsigned long long)base_addr,
            (unsigned long long)offset,
            (unsigned long long)target_addr);

    int r = proc_read_mem(pid, target_addr, orig_bytes, sizeof(orig_bytes));
    fprintf(log, "[READ] ret=%d | bytes: %02X %02X %02X %02X %02X %02X %02X %02X\n",
            r, orig_bytes[0], orig_bytes[1], orig_bytes[2], orig_bytes[3],
            orig_bytes[4], orig_bytes[5], orig_bytes[6], orig_bytes[7]);

    if (r == 0 && memcmp(orig_bytes, expected, 5) == 0) {
        fprintf(log, "[MATCH] Original bytes match! Writing patch...\n");
        int w = proc_write_mem(pid, target_addr, patch, sizeof(patch));
        fprintf(log, "[WRITE] ret=%d\n", w);

        uint8_t after_bytes[8] = {0};
        proc_read_mem(pid, target_addr, after_bytes, sizeof(after_bytes));
        fprintf(log, "[AFTER] bytes: %02X %02X %02X %02X %02X %02X %02X %02X\n",
                after_bytes[0], after_bytes[1], after_bytes[2], after_bytes[3],
                after_bytes[4], after_bytes[5], after_bytes[6], after_bytes[7]);
    } else {
        fprintf(log, "[SKIP] Bytes did not match expected sequence. No write performed.\n");
    }
    fflush(log);
}

int main(void) {
    FILE *log = fopen("/data/av_log.txt", "w");
    if (!log) return -1;

    fprintf(log, "=== libSceAvSetting 2160p Diagnostic & Patch Log ===\n");
    fflush(log);

    uint64_t ghidra_base = 0x826c5e000ULL;
    uint64_t patch_offset = 0x101ed8ULL;

    test_target_process("SceShellCore", ghidra_base, patch_offset, log);
    test_target_process("SceShellUI", ghidra_base, patch_offset, log);

    fprintf(log, "\n=== Finished ===\n");
    fclose(log);
    return 0;
}
