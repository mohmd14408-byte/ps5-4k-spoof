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

static pid_t find_shellui_pid(void) {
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
        if (strncmp(ki->ki_comm, "SceShellUI", sizeof(ki->ki_comm)) == 0) {
            pid = ki->ki_pid;
            break;
        }
        off += (size_t)ki->ki_structsize;
    }
    free(buf);
    return pid;
}

int main(void) {
    pid_t pid = find_shellui_pid();
    if (pid < 0) {
        send_notify("[4K-Spoof] ما لقيت عملية SceShellUI!");
        return 1;
    }

    uint32_t handle = 0;
    if (kernel_dynlib_handle(pid, "libSceVideoOut.sprx", &handle) < 0) {
        send_notify("[4K-Spoof] تعذر الوصول إلى libSceVideoOut.sprx");
        return 1;
    }

    intptr_t func_addr = kernel_dynlib_dlsym(pid, handle, "sceVideoOutGetResolutionStatus");
    if (func_addr <= 0) {
        send_notify("[4K-Spoof] تعذر إيجاد دالة sceVideoOutGetResolutionStatus");
        return 1;
    }

    const uint8_t patch_bytes[] = {
        0x48, 0x85, 0xF6,
        0x74, 0x26,
        0xC7, 0x06, 0x00, 0x0F, 0x00, 0x00,
        0xC7, 0x46, 0x04, 0x70, 0x08, 0x00, 0x00,
        0xC7, 0x46, 0x08, 0x00, 0x0F, 0x00, 0x00,
        0xC7, 0x46, 0x0C, 0x70, 0x08, 0x00, 0x00,
        0x48, 0xC7, 0x46, 0x10, 0x06, 0x00, 0x00, 0x00,
        0x31, 0xC0,
        0xC3,
        0xB8, 0x02, 0x00, 0x29, 0x80,
        0xC3
    };

    if (mdbg_copyin(pid, patch_bytes, func_addr, sizeof(patch_bytes)) < 0) {
        send_notify("[4K-Spoof] فشل الحقن في SceShellUI!");
        return 1;
    }

    uint8_t verify_buf[sizeof(patch_bytes)];
    if (mdbg_copyout(pid, func_addr, verify_buf, sizeof(verify_buf)) < 0 ||
        memcmp(verify_buf, patch_bytes, sizeof(patch_bytes)) != 0) {
        send_notify("[4K-Spoof] فشل التحقق من الكتابة في الذاكرة!");
        return 1;
    }

    char ok_msg[128];
    snprintf(ok_msg, sizeof(ok_msg), "[4K-Spoof] تم التفعيل على SceShellUI (PID: %d)", (int)pid);
    send_notify(ok_msg);

    return 0;
}
