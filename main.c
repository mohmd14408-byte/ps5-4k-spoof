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
    pid_t pid = find_proc_pid("SceShellUI");
    if (pid < 0) {
        send_notify("[4K-Probe] ما لقيت SceShellUI");
        return 1;
    }

    uint32_t handle = 0;
    if (kernel_dynlib_handle(pid, "libSceAvSetting.sprx", &handle) < 0) {
        send_notify("[4K-Probe] مكتبة libSceAvSetting غير محملة في SceShellUI");
        return 1;
    }

    const char *syms[] = {
        "sceAvSettingGetCurrentHdmiMonitorInfo",
        "sceAvSettingGetHdmiMonitorInfo",
        "sceAvSettingGetVideoOutMode",
        "sceAvSettingGetDeviceInfo",
        "sceAvSettingGetCurrentVideoOutputMode"
    };

    char msg[512];
    int pos = snprintf(msg, sizeof(msg), "[4K-Probe] PID:%d H:%u\n", (int)pid, handle);
    int found = 0;

    for (size_t i = 0; i < sizeof(syms) / sizeof(syms[0]); i++) {
        intptr_t addr = kernel_dynlib_dlsym(pid, handle, syms[i]);
        if (addr > 0) {
            pos += snprintf(msg + pos, sizeof(msg) - (size_t)pos, "OK: %s\n", syms[i]);
            found++;
        }
    }

    if (!found) {
        snprintf(msg + pos, sizeof(msg) - (size_t)pos, "ولا دالة تطابقت!");
    }

    send_notify(msg);
    return 0;
}
