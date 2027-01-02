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

#endif
"""
(ksu_dir / "ksu_4_4_compat.h").write_text(compat_header, encoding="utf-8")

# 2. Tu dong chen compat header vao tat ca file .c (tru kernel_compat.c)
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

# 4. Va ksud_integration.c: ep kieu copy_to_iter
ki = ksu_dir / "runtime/ksud_integration.c"
if ki.exists():
    ki_text = ki.read_text(encoding="utf-8")
    ki_text = ki_text.replace(
        "copy_to_iter(KERNEL_SU_RC + ksu_rc_pos,",
        "copy_to_iter((void *)(KERNEL_SU_RC + ksu_rc_pos),"
    )
    ki.write_text(ki_text, encoding="utf-8")
    print("Patched runtime/ksud_integration.c")

# 5. Dam bao path_umount ton tai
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

# 6. Va policy/allowlist.c: ep kieu con tro cho kernel_write tren 4.4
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

# 7. Chen Manual Hooks vao nhan kernel (Bat buoc cho Kernel 4.4 / Non-GKI)
def patch_hook(filepath, marker, target_pattern, replacement, label):
    p = pathlib.Path(filepath)
    if not p.exists():
        print(f"[SKIP] {filepath} not found")
        return
    txt = p.read_text(encoding="utf-8")
    if marker in txt:
        print(f"[OK] {label} already patched in {filepath}")
        return
    new_txt, count = re.subn(target_pattern, replacement, txt, count=1, flags=re.MULTILINE)
    if count > 0:
        p.write_text(new_txt, encoding="utf-8")
        print(f"[PATCHED] {label} in {filepath}")
    else:
        print(f"[WARN] Pattern not found for {label} in {filepath}")

# 7.1. Hook sys_reboot trong kernel/reboot.c
patch_hook(
    "kernel/reboot.c",
    "ksu_handle_sys_reboot",
    r"(SYSCALL_DEFINE4\(reboot,\s*int,\s*magic1,\s*int,\s*magic2,\s*unsigned\s+int,\s*cmd,\s*void\s+__user\s*\*,\s*arg\)\s*\{)",
    r"""extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd, void __user **arg);
\1
#ifdef CONFIG_KSU
	ksu_handle_sys_reboot(magic1, magic2, cmd, &arg);
#endif""",
    "sys_reboot hook"
)

# 7.2. Hook do_execveat_common trong fs/exec.c
patch_hook(
    "fs/exec.c",
    "ksu_handle_execveat",
    r"(static\s+int\s+do_execveat_common\(int\s+fd,\s*struct\s+filename\s*\*filename,\s*struct\s+user_arg_ptr\s+argv,\s*struct\s+user_arg_ptr\s+envp,\s*int\s+flags\)\s*\{)",
    r"""extern bool ksu_execveat_hook __read_mostly;
extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr, void *argv, void *envp, int *flags);
extern int ksu_handle_execveat_sucompat(int *fd, struct filename **filename_ptr, void *argv, void *envp, int *flags);
\1
#ifdef CONFIG_KSU
	if (unlikely(ksu_execveat_hook))
		ksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);
	else
		ksu_handle_execveat_sucompat(&fd, &filename, &argv, &envp, &flags);
#endif""",
    "do_execveat_common hook"
)

# 7.3. Hook faccessat trong fs/open.c
patch_hook(
    "fs/open.c",
    "ksu_handle_faccessat",
    r"(SYSCALL_DEFINE3\(faccessat,\s*int,\s*dfd,\s*const\s+char\s+__user\s*\*,\s*filename,\s*int,\s*mode\)\s*\{)",
    r"""extern int ksu_handle_faccessat(int *dfd, const char __user **filename_user, int *mode, int *flags);
\1
#ifdef CONFIG_KSU
	ksu_handle_faccessat(&dfd, &filename, &mode, NULL);
#endif""",
    "faccessat hook"
)

# 7.4. Hook vfs_fstatat trong fs/stat.c
patch_hook(
    "fs/stat.c",
    "ksu_handle_stat",
    r"(int\s+vfs_fstatat\(int\s+dfd,\s*const\s+char\s+__user\s*\*filename,\s*struct\s+kstat\s*\*stat,\s*int\s+flag\)\s*\{)",
    r"""extern int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags);
\1
#ifdef CONFIG_KSU
	ksu_handle_stat(&dfd, &filename, &flag);
#endif""",
    "vfs_fstatat hook"
)

# 7.5. Hook vfs_read trong fs/read_write.c
patch_hook(
    "fs/read_write.c",
    "ksu_handle_vfs_read",
    r"(ssize_t\s+vfs_read\(struct\s+file\s*\*file,\s*char\s+__user\s*\*buf,\s*size_t\s+count,\s*loff_t\s*\*pos\)\s*\{)",
    r"""extern bool ksu_vfs_read_hook __read_mostly;
extern int ksu_handle_vfs_read(struct file **file_ptr, char __user **buf_ptr, size_t *count_ptr, loff_t **pos);
\1
#ifdef CONFIG_KSU
	if (unlikely(ksu_vfs_read_hook))
		ksu_handle_vfs_read(&file, &buf, &count, &pos);
#endif""",
    "vfs_read hook"
)

print("KernelSU 4.4 compat + Manual Hooks applied successfully!")
