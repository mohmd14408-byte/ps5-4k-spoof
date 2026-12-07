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
        send_notify("[4K-LibDump] ما لقيت SceShellUI");
        return 1;
    }

    uint32_t handle = 0;
    if (kernel_dynlib_handle(pid, "libSceAvSetting.sprx", &handle) < 0) {
        send_notify("[4K-LibDump] فشل فتح libSceAvSetting");
        return 1;
    }

    intptr_t sym_addr = kernel_dynlib_dlsym(pid, handle, "sceAvSettingGetDeviceInfo");
    if (sym_addr <= 0) {
        send_notify("[4K-LibDump] فشل إيجاد الدالة");
        return 1;
    }

    // البحث عن بداية ونهاية المكتبة في الذاكرة (صفحة 4KB بكل خطوة)
    const size_t PAGE = 0x1000;
    uint8_t page_buf[0x1000];
    intptr_t start = sym_addr & ~(intptr_t)(PAGE - 1);
    intptr_t end = start + PAGE;

    // رجوع للخلف حتى بداية القسم (بحد أقصى 1MB)
    for (int i = 0; i < 256; i++) {
        if (mdbg_copyout(pid, start - PAGE, page_buf, PAGE) < 0) break;
        start -= PAGE;
    }

    // تقدم للأمام حتى نهاية القسم (بحد أقصى 2MB)
    for (int i = 0; i < 512; i++) {
        if (mdbg_copyout(pid, end, page_buf, PAGE) < 0) break;
        end += PAGE;
    }

    size_t total_size = (size_t)(end - start);
    FILE *f = fopen("/data/libSceAvSetting_dump.bin", "wb");
    if (!f) {
        send_notify("[4K-LibDump] فشل إنشاء ملف bin في /data/");
        return 1;
    }

    for (intptr_t cur = start; cur < end; cur += PAGE) {
        if (mdbg_copyout(pid, cur, page_buf, PAGE) < 0) {
            memset(page_buf, 0, PAGE);
        }
        fwrite(page_buf, 1, PAGE, f);
    }
    fclose(f);

    FILE *info = fopen("/data/libSceAvSetting_info.txt", "w");
    if (info) {
        fprintf(info, "Base Address: 0x%lx\n", (unsigned long)start);
        fprintf(info, "End Address:  0x%lx\n", (unsigned long)end);
        fprintf(info, "Total Size:   0x%zx (%zu bytes)\n", total_size, total_size);
        fprintf(info, "GetDeviceInfo: 0x%lx\n", (unsigned long)sym_addr);
        fclose(info);
    }

    char msg[256];
    snprintf(msg, sizeof(msg), "[4K-LibDump] تم السحب بنجاح!\nSize: %zu KB\nBase: 0x%lx",
             total_size / 1024, (unsigned long)start);
    send_notify(msg);
    return 0;
}
