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
    pid_t pid = find_proc_pid("SceShellUI");
    if (pid < 0) {
        send_notify("[4K-Patch] ما لقيت SceShellUI");
        return 1;
    }

    uint32_t handle = 0;
    if (kernel_dynlib_handle(pid, "libSceAvSetting.sprx", &handle) < 0) {
        send_notify("[4K-Patch] فشل فتح libSceAvSetting");
        return 1;
    }

    intptr_t addr = kernel_dynlib_dlsym(pid, handle, "sceAvSettingGetHdmiMonitorInfo");
    if (addr <= 0) {
        send_notify("[4K-Patch] فشل إيجاد الدالة");
        return 1;
    }

    intptr_t target = addr + 0x105;
    const uint8_t expected[6] = { 0x8B, 0x47, 0x1C, 0x89, 0x46, 0x1C };
    uint8_t cur[6];

    if (mdbg_copyout(pid, target, cur, sizeof(cur)) < 0 ||
        memcmp(cur, expected, sizeof(expected)) != 0) {
        send_notify("[4K-Patch] البايتات ما تطابقت! تم الإيقاف للأمان.");
        return 1;
    }

    // استبدال نسخ الـ 11 حقل (0x1C..0x6C) بـ: or dword ptr [rsi+off], -1; nop; nop
    uint8_t patch[66];
    const uint8_t offsets[11] = {
        0x1C, 0x24, 0x2C, 0x34, 0x3C, 0x44, 0x4C, 0x54, 0x5C, 0x64, 0x6C
    };
    for (int i = 0; i < 11; i++) {
        patch[i * 6 + 0] = 0x83;
        patch[i * 6 + 1] = 0x4E;
        patch[i * 6 + 2] = offsets[i];
        patch[i * 6 + 3] = 0xFF;
        patch[i * 6 + 4] = 0x90;
        patch[i * 6 + 5] = 0x90;
    }

    if (mdbg_copyin(pid, patch, target, sizeof(patch)) < 0) {
        send_notify("[4K-Patch] فشل الحقن في الذاكرة!");
        return 1;
    }

    uint8_t verify[sizeof(patch)];
    if (mdbg_copyout(pid, target, verify, sizeof(verify)) < 0 ||
        memcmp(verify, patch, sizeof(patch)) != 0) {
        send_notify("[4K-Patch] فشل التحقق من الكتابة!");
        return 1;
    }

    send_notify("[4K-Patch] تم الحقن بنجاح! ادخل الإعدادات وشيك على 2160p");
    return 0;
}
