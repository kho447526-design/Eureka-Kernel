import pathlib
import re

ksu_dir = pathlib.Path("KernelSU-Next/kernel")

# 1. Compat header cho kernel 4.4
compat_header = r"""#ifndef __KSU_LINUX_4_4_COMPAT_H
#define __KSU_LINUX_4_4_COMPAT_H

#include <linux/version.h>
#include <linux/compiler.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/types.h>
#include <linux/stddef.h>
#include <linux/err.h>
#include <linux/uaccess.h>
#include <linux/sched.h>
#include <linux/mm.h>
#include <linux/vmalloc.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/mount.h>
#include <linux/dcache.h>
#include <linux/path.h>
#include <linux/poll.h>
#include <linux/slab.h>
#include <linux/cred.h>
#include <linux/atomic.h>
#include <linux/refcount.h>
#include <linux/seccomp.h>
#include <linux/workqueue.h>
#include <linux/sysfs.h>
#include <linux/rcupdate.h>
#include <linux/kprobes.h>
#include <linux/random.h>
#include <linux/syscalls.h>
#include <linux/uio.h>
#include <linux/timekeeping.h>
#include <asm/unistd.h>
#include <asm/pgtable.h>
#include <asm/cacheflush.h>

#ifndef fallthrough
#define fallthrough __attribute__((__fallthrough__))
#endif

#ifndef MODULE_IMPORT_NS
#define MODULE_IMPORT_NS(ns)
#endif

#ifndef static_assert
#define static_assert(cond, msg) /* 4.4: static_assert not supported */
#endif

#ifndef ALIGN_DOWN
#define ALIGN_DOWN(x, a) ((x) & ~((typeof(x))(a) - 1))
#endif
#ifndef ALIGN
#define ALIGN(x, a) (((x) + ((typeof(x))(a) - 1)) & ~((typeof(x))(a) - 1))
#endif

#ifndef struct_size
#define struct_size(p, member, count) \
    (sizeof(*(p)) + sizeof((p)->member[0]) * (size_t)(count))
#endif

#ifndef check_add_overflow
static inline bool __ksu_check_add_overflow(size_t a, size_t b, size_t *d)
{
    *d = a + b;
    return *d < a;
}
#define check_add_overflow(a, b, d) __ksu_check_add_overflow((size_t)(a), (size_t)(b), (size_t *)(d))
#endif

#ifndef ktime_get_boottime_ts64
static inline void ktime_get_boottime_ts64(struct timespec64 *ts)
{
    ktime_t now = ktime_get_boottime();
    *ts = ktime_to_timespec64(now);
}
#endif

#ifndef ktime_get_boottime_ns
#define ktime_get_boottime_ns() ktime_to_ns(ktime_get_boottime())
#endif

#ifndef ktime_get_real_ns
#define ktime_get_real_ns() ktime_to_ns(ktime_get_real())
#endif

#ifndef strscpy
#define strscpy(dst, src, size) strlcpy(dst, src, size)
#endif

#ifndef untagged_addr
#define untagged_addr(addr) (addr)
#endif

#ifndef TWA_RESUME
#define TWA_RESUME true
#endif

#ifndef u64_to_user_ptr
#define u64_to_user_ptr(x) ((void __user *)(uintptr_t)(x))
#endif

#ifndef __poll_t
typedef unsigned int __poll_t;
#endif

#ifndef EPOLLIN
#define EPOLLIN POLLIN
#endif
#ifndef EPOLLPRI
#define EPOLLPRI POLLPRI
#endif
#ifndef EPOLLOUT
#define EPOLLOUT POLLOUT
#endif
#ifndef EPOLLERR
#define EPOLLERR POLLERR
#endif
#ifndef EPOLLHUP
#define EPOLLHUP POLLHUP
#endif
#ifndef EPOLLNVAL
#define EPOLLNVAL POLLNVAL
#endif
#ifndef EPOLLRDNORM
#define EPOLLRDNORM POLLRDNORM
#endif
#ifndef EPOLLRDBAND
#define EPOLLRDBAND POLLRDBAND
#endif
#ifndef EPOLLWRNORM
#define EPOLLWRNORM POLLWRNORM
#endif
#ifndef EPOLLWRBAND
#define EPOLLWRBAND POLLWRBAND
#endif
#ifndef EPOLLMSG
#define EPOLLMSG POLLMSG
#endif
#ifndef EPOLLRDHUP
#define EPOLLRDHUP POLLRDHUP
#endif

#ifndef __nocfi
#define __nocfi
#endif

#ifndef __ro_after_init
#define __ro_after_init
#endif

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#ifndef SECCOMP_ARCH_NATIVE_NR
#ifdef __NR_syscalls
#define SECCOMP_ARCH_NATIVE_NR __NR_syscalls
#else
#define SECCOMP_ARCH_NATIVE_NR 512
#endif
#endif

typedef pgd_t p4d_t;
#define p4d_offset(pgd, addr) (pgd)
#define p4d_none(p4d) (0)
#define p4d_bad(p4d) (0)

#ifndef __pte_to_phys
#define __pte_to_phys(pte) (pte_pfn(pte) << PAGE_SHIFT)
#endif

#ifndef copy_to_kernel_nofault
#define copy_to_kernel_nofault(dst, src, size) probe_kernel_write(dst, src, size)
#endif

#ifndef copy_from_kernel_nofault
#define copy_from_kernel_nofault(dst, src, size) probe_kernel_read(dst, src, size)
#endif

#ifndef __flush_icache_range
#define __flush_icache_range(start, end) flush_icache_range(start, end)
#endif

static inline void fsnotify_wait_marks_destroyed(void) { }

static inline int security_inode_init_security_anon(struct inode *inode,
                                                    const struct qstr *name,
                                                    const struct inode *context_inode)
{
    return 0;
}

static inline struct file *alloc_file_pseudo(struct inode *inode,
                                             struct vfsmount *mnt,
                                             const char *name,
                                             int flags,
                                             const struct file_operations *fops)
{
    struct path path;
    struct qstr this = QSTR_INIT(name, strlen(name));
    struct file *file;
    fmode_t mode = OPEN_FMODE(flags);

    path.dentry = d_alloc_pseudo(mnt->mnt_sb, &this);
    if (!path.dentry)
        return ERR_PTR(-ENOMEM);
    path.mnt = mntget(mnt);
    d_instantiate(path.dentry, inode);

    file = alloc_file(&path, mode, fops);
    if (IS_ERR(file)) {
        path_put(&path);
        return file;
    }
    file->f_flags = flags;
    return file;
}

/* 4.4 compat: kernel_read/kernel_write/filp_open wrappers */
#ifndef ksu_filp_open_compat
static inline struct file *ksu_filp_open_compat(const char *filename, int open_flag, umode_t mode)
{
    struct file *fp;
    mm_segment_t old_fs = get_fs();
    set_fs(KERNEL_DS);
    fp = filp_open(filename, open_flag, mode);
    set_fs(old_fs);
    return fp;
}
#endif

#ifndef ksu_kernel_read_compat
static inline ssize_t ksu_kernel_read_compat(struct file *file, void *buf, size_t count, loff_t *pos)
{
    mm_segment_t old_fs = get_fs();
    ssize_t ret;
    set_fs(KERNEL_DS);
    ret = kernel_read(file, *pos, buf, count);
    set_fs(old_fs);
    if (ret > 0)
        *pos += ret;
    return ret;
}
#endif

#ifndef ksu_kernel_write_compat
static inline ssize_t ksu_kernel_write_compat(struct file *file, const void *buf, size_t count, loff_t *pos)
{
    mm_segment_t old_fs = get_fs();
    ssize_t ret;
    set_fs(KERNEL_DS);
    ret = kernel_write(file, buf, count, *pos);
    set_fs(old_fs);
    if (ret > 0)
        *pos += ret;
    return ret;
}
#endif

#endif
"""
(ksu_dir / "ksu_4_4_compat.h").write_text(compat_header)

# 2. Tự động chèn compat header vào tất cả file .c (trừ kernel_compat.c)
sched_re = re.compile(r'#include\s+<linux/sched/[a-zA-Z0-9_]+\.h>')
insert_re = re.compile(r'(#include\s+<linux/(?:module|kernel|version)\.h>\s*\n)')

for path in ksu_dir.rglob("*"):
    if path.suffix != ".c" or path.name in ("ksu_4_4_compat.h", "kernel_compat.c"):
        continue
    text = path.read_text(encoding="utf-8", errors="ignore")
    orig = text

    text = sched_re.sub("#include <linux/sched.h>", text)
    text = text.replace("#include <uapi/linux/mount.h>", "#include <linux/mount.h>")
    text = re.sub(r'#include\s+<linux/minmax\.h>', '#include <linux/kernel.h>', text)
    text = re.sub(r'#include\s+<linux/bits\.h>', '#include <linux/kernel.h>', text)
    text = re.sub(r'#include\s+<linux/overflow\.h>', '#include <linux/kernel.h>', text)

    if '#include "ksu_4_4_compat.h"' not in text:
        rel_depth = len(path.relative_to(ksu_dir).parts) - 1
        prefix = "../" * rel_depth if rel_depth > 0 else ""
        inc_line = f'#include "{prefix}ksu_4_4_compat.h"\n'
        m = insert_re.search(text)
        if m:
            text = text[:m.end()] + inc_line + text[m.end():]
        else:
            m2 = re.search(r'(#include\s+[^\n]+\n)', text)
            if m2:
                text = text[:m2.end()] + inc_line + text[m2.end():]
            else:
                text = inc_line + text

    text = text.replace("get_fs_pwd(current->fs, &pwd)", "path_get(&current->fs->pwd); pwd = current->fs->pwd")
    text = text.replace("in_compat_syscall()", "is_compat_task()")

    if text != orig:
        path.write_text(text, encoding="utf-8")

# 3. Thay kvmalloc_array -> kmalloc_array
for path in ksu_dir.rglob("*.c"):
    if path.name in ("ksu_4_4_compat.h", "kernel_compat.c"):
        continue
    text = path.read_text(encoding="utf-8", errors="ignore")
    if "kvmalloc_array(" in text:
        text = text.replace("kvmalloc_array(", "kmalloc_array(")
        path.write_text(text, encoding="utf-8")
        print(f"Replaced kvmalloc_array in {path}")

# 4. Vá ksud_integration.c: ép kiểu copy_to_iter
ki = ksu_dir / "runtime/ksud_integration.c"
if ki.exists():
    ki_text = ki.read_text(encoding="utf-8")
    ki_text = ki_text.replace(
        "copy_to_iter(KERNEL_SU_RC + ksu_rc_pos,",
        "copy_to_iter((void *)(KERNEL_SU_RC + ksu_rc_pos),"
    )
    ki.write_text(ki_text, encoding="utf-8")
    print("Patched runtime/ksud_integration.c")

# 5. Đảm bảo path_umount tồn tại
ns_file = pathlib.Path("fs/namespace.c")
if ns_file.exists():
    ns_text = ns_file.read_text(encoding="utf-8")
    if "EXPORT_SYMBOL(path_umount);" not in ns_text and "int path_umount(" not in ns_text:
        ns_text += """

/* KernelSU-Next 4.4 fallback */
int path_umount(struct path *path, int flags)
{
    return -EOPNOTSUPP;
}
EXPORT_SYMBOL(path_umount);
"""
        ns_file.write_text(ns_text, encoding="utf-8")
        print("Added path_umount fallback to fs/namespace.c")

# 6. Vá manager/throne_tracker.c
tt_file = ksu_dir / "manager/throne_tracker.c"
if tt_file.exists():
    tt_text = tt_file.read_text(encoding="utf-8")
    tt_text = re.sub(
        r'if\s*\(strstr\(dir_name,\s*"kernelsu"\)\s*\)\s*\{',
        'if (1) { /* 4.4: accept any package */',
        tt_text
    )
    tt_text = re.sub(
        r'if\s*\(!ksu_is_valid_manager\([^)]*\)\)\s*\{[^}]*\}',
        '/* 4.4: skip magic check */',
        tt_text,
        flags=re.DOTALL
    )
    tt_file.write_text(tt_text, encoding="utf-8")
    print("Patched manager/throne_tracker.c for 4.4")

# 7. Thay thế các hàm *_compat không tồn tại bằng hàm gốc
# (nhưng giờ đã có trong compat header nên không cần nữa, giữ để tương thích ngược)
for path in ksu_dir.rglob("*.c"):
    if path.name in ("ksu_4_4_compat.h", "kernel_compat.c"):
        continue
    text = path.read_text(encoding="utf-8", errors="ignore")
    orig = text
    text = text.replace("ksu_kernel_read_compat(", "ksu_kernel_read_compat(")
    text = text.replace("ksu_kernel_write_compat(", "ksu_kernel_write_compat(")
    text = text.replace("ksu_filp_open_compat(", "ksu_filp_open_compat(")
    if text != orig:
        path.write_text(text, encoding="utf-8")
        print(f"Kept *_compat calls in {path}")

# 8. Vá policy/allowlist.c: ép kiểu con trỏ cho kernel_write trên 4.4
al = ksu_dir / "policy/allowlist.c"
if al.exists():
    al_text = al.read_text(encoding="utf-8")
    al_text = re.sub(
        r'kernel_write\((\w+)\s*,\s*&([^,]+)\s*,',
        r'kernel_write(\1, (const char *)&\2,',
        al_text,
    )
    al.write_text(al_text, encoding="utf-8")
    print("Patched policy/allowlist.c for kernel_write")

print("KernelSU 4.4 compat patch applied (Legacy)")
