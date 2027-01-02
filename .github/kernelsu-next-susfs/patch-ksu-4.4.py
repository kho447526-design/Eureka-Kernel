import pathlib
import re

ksu_dir = pathlib.Path("KernelSU-Next/kernel")

# 1. Tạo compat header cho kernel 4.4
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

#ifndef kvmalloc
static inline void *ksu_kvmalloc(size_t size, gfp_t flags)
{
    void *ret;
    if (size <= PAGE_SIZE)
        return kmalloc(size, flags);
    ret = kmalloc(size, flags | __GFP_NOWARN | __GFP_NORETRY);
    if (!ret)
        ret = __vmalloc(size, flags, PAGE_KERNEL);
    return ret;
}
#define kvmalloc(size, flags) ksu_kvmalloc(size, flags)
#endif

#ifndef kvmalloc_array
static inline void *ksu_kvmalloc_array(size_t n, size_t size, gfp_t flags)
{
    if (size != 0 && n > (~(size_t)0) / size)
        return NULL;
    return ksu_kvmalloc(n * size, flags);
}
#define kvmalloc_array(n, size, flags) ksu_kvmalloc_array(n, size, flags)
#endif

#ifndef kvzalloc
#define kvzalloc(size, flags) ksu_kvmalloc(size, (flags) | __GFP_ZERO)
#endif

#ifndef kvcalloc
static inline void *ksu_kvcalloc(size_t n, size_t size, gfp_t flags)
{
    return ksu_kvmalloc_array(n, size, (flags) | __GFP_ZERO);
}
#define kvcalloc(n, size, flags) ksu_kvcalloc(n, size, flags)
#endif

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

static inline long ksu_copy_from_user_nofault(void *dst, const void __user *src, size_t size)
{
    mm_segment_t old_fs;
    long ret;

    old_fs = get_fs();
    set_fs(KERNEL_DS);
    pagefault_disable();
    ret = copy_from_user(dst, src, size);
    pagefault_enable();
    set_fs(old_fs);
    return ret;
}

static inline long ksu_copy_to_user_nofault(void __user *dst, const void *src, size_t size)
{
    mm_segment_t old_fs;
    long ret;

    old_fs = get_fs();
    set_fs(KERNEL_DS);
    pagefault_disable();
    ret = copy_to_user(dst, src, size);
    pagefault_enable();
    set_fs(old_fs);
    return ret;
}

#endif
"""
(ksu_dir / "ksu_4_4_compat.h").write_text(compat_header)

# 2. Tự động chèn compat header vào tất cả file .c và thay API
sched_re = re.compile(r'#include\s+<linux/sched/[a-zA-Z0-9_]+\.h>')
insert_re = re.compile(r'(#include\s+<linux/(?:module|kernel|version)\.h>\s*\n)')

for path in ksu_dir.rglob("*"):
    if path.suffix != ".c" or path.name == "ksu_4_4_compat.h":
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

print("KernelSU 4.4 compat patch applied (Legacy)")
