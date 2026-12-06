#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/param.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <sys/user.h>

#include <ps5/kernel.h>
#include <ps5/mdbg.h>

typedef struct notify_request {
    char unused[45];
    char message[3075];
} notify_request_t;

extern int sceKernelSendNotificationRequest(int, notify_request_t*, size_t, int);

static void send_notify(const char *msg) {
    notify_request_t req;
    memset(&req, 0, sizeof(req));
    strncpy(req.message, msg, sizeof(req.message) - 1);
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

static pid_t find_proc_pid(const char *target) {
    int mib[3] = { CTL_KERN, KERN_PROC, KERN_PROC_PROC };
    size_t len = 0;
    uint8_t *buf = NULL;

    for (int tries = 0; tries < 5 && !buf; tries++) {
        if (sysctl(mib, 3, NULL, &len, NULL, 0) < 0) return -1;
        len += len / 8 + sizeof(struct kinfo_proc);
        buf = malloc(len);
        if (!buf) return -1;
        if (sysctl(mib, 3, buf, &len, NULL, 0) < 0) {
            free(buf);
            buf = NULL;
            if (errno != ENOMEM) return -1;
        }
    }
    if (!buf) return -1;

    pid_t pid = -1;
    size_t off = 0;
    while (len - off >= sizeof(struct kinfo_proc)) {
        struct kinfo_proc *ki = (struct kinfo_proc *)(buf + off);
        if (ki->ki_structsize < (int)sizeof(*ki) ||
            (size_t)ki->ki_structsize > len - off) break;
        if (strncmp(ki->ki_comm, target, sizeof(ki->ki_comm)) == 0) {
            pid = ki->ki_pid;
            break;
        }
        off += (size_t)ki->ki_structsize;
    }
    free(buf);
    return pid;
}

int main(void) {
    FILE *f = fopen("/data/av_debug.txt", "w");
    if (!f) {
        send_notify("[4K-Debug] فشل إنشاء /data/av_debug.txt");
        return 1;
    }

    const char *procs[2] = { "SceShellUI", "SceShellCore" };
    intptr_t devinfo_addr = 0;
    pid_t ui_pid = -1;

    for (int p = 0; p < 2; p++) {
        pid_t pid = find_proc_pid(procs[p]);
        fprintf(f, "=== %s (PID: %d) ===\n", procs[p], (int)pid);
        if (pid < 0) continue;

        uint32_t handle = 0;
        if (kernel_dynlib_handle(pid, "libSceAvSetting.sprx", &handle) == 0) {
            intptr_t a1 = kernel_dynlib_dlsym(pid, handle, "sceAvSettingGetHdmiMonitorInfo");
            intptr_t a2 = kernel_dynlib_dlsym(pid, handle, "sceAvSettingGetDeviceInfo");
            fprintf(f, "libSceAvSetting.sprx Handle: %u\n", handle);
            fprintf(f, "  GetHdmiMonitorInfo: 0x%lx\n", (unsigned long)a1);
            fprintf(f, "  GetDeviceInfo:      0x%lx\n", (unsigned long)a2);
            if (p == 0 && a2 > 0) {
                ui_pid = pid;
                devinfo_addr = a2;
            }
        } else {
            fprintf(f, "libSceAvSetting.sprx: NOT LOADED\n");
        }
    }

    if (ui_pid > 0 && devinfo_addr > 0) {
        uint8_t bytes[512];
        if (mdbg_copyout(ui_pid, devinfo_addr, bytes, sizeof(bytes)) == 0) {
            fprintf(f, "\n=== DUMP sceAvSettingGetDeviceInfo (512B) ===\n");
            for (size_t i = 0; i < sizeof(bytes); i++) {
                fprintf(f, "%02X%s", bytes[i], ((i + 1) % 16 == 0) ? "\n" : " ");
            }
        } else {
            fprintf(f, "\nFailed to dump GetDeviceInfo\n");
        }
    }

    fclose(f);
    send_notify("[4K-Debug] تم الحفظ في /data/av_debug.txt");
    return 0;
}
