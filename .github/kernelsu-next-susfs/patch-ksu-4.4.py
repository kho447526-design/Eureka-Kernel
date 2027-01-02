import pathlib
import re

ksu_dir = pathlib.Path("KernelSU-Next/kernel")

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

#ifndef __has_include
#define __has_include(x) 0
#endif

#if __has_include(<linux/bits.h>)
#include <linux/bits.h>
#else
#ifndef BIT
#define BIT(nr) (1UL << (nr))
#endif
#ifndef BIT_ULL
#define BIT_ULL(nr) (1ULL << (nr))
#endif
#ifndef GENMASK
#define GENMASK(h, l) (((~0UL) << (l)) & (~0UL >> (BITS_PER_LONG - 1 - (h))))
#endif
#endif

#if __has_include(<linux/minmax.h>)
#include <linux/minmax.h>
#else
#ifndef min
#define min(x, y) ({ typeof(x) _min1 = (x); typeof(y) _min2 = (y); (void) (&_min1 == &_min2); _min1 < _min2 ? _min1 : _min2; })
#endif
#ifndef max
#define max(x, y) ({ typeof(x) _max1 = (x); typeof(y) _max2 = (y); (void) (&_max1 == &_max2); _max1 > _max2 ? _max1 : _max2; })
#endif
#ifndef min_t
#define min_t(type, x, y) ({ type __min1 = (x); type __min2 = (y); __min1 < __min2 ? __min1 : __min2; })
#endif
#ifndef max_t
#define max_t(type, x, y) ({ type __max1 = (x); type __max2 = (y); __max1 > __max2 ? __max1 : __max2; })
#endif
#endif

#if __has_include(<linux/overflow.h>)
#include <linux/overflow.h>
#else
static inline bool ksu_check_add_overflow(size_t a, size_t b, size_t *d)
{
    *d = a + b;
    return *d < a;
}
static inline bool ksu_check_mul_overflow(size_t a, size_t b, size_t *d)
{
    if (a != 0 && b > (~(size_t)0) / a)
        return true;
    *d = a * b;
    return false;
}
#ifndef check_add_overflow
#define check_add_overflow(a, b, d) ksu_check_add_overflow((size_t)(a), (size_t)(b), (size_t *)(d))
#endif
#ifndef check_mul_overflow
#define check_mul_overflow(a, b, d) ksu_check_mul_overflow((size_t)(a), (size_t)(b), (size_t *)(d))
#endif
#ifndef array_size
#define array_size(a, b) ((a) * (b))
#endif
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

#ifndef fallthrough
#define fallthrough __attribute__((__fallthrough__))
#endif

#ifndef MODULE_IMPORT_NS
#define MODULE_IMPORT_NS(ns)
#endif

#ifndef static_assert
#define static_assert(cond, msg) /* 4.4: static_assert not supported */
#endif

#ifndef untagged_addr
#define untagged_addr(addr) (addr)
#endif

#ifndef TWA_RESUME
#define TWA_RESUME true
#endif

#ifndef ktime_get_boottime_ns
#define ktime_get_boottime_ns() ktime_to_ns(ktime_get_boottime())
#endif

#ifndef ktime_get_real_ns
#define ktime_get_real_ns() ktime_to_ns(ktime_get_real())
#endif

#ifndef ktime_get_boottime_ts64
static inline void ktime_get_boottime_ts64(struct timespec64 *ts)
{
    ktime_t now = ktime_get_boottime();
    *ts = ktime_to_timespec64(now);
}
#endif

#ifndef strscpy
#define strscpy(dst, src, size) strlcpy(dst, src, size)
#endif

#ifndef __user
#define __user
#endif

#ifndef __ro_after_init
#define __ro_after_init
#endif

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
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

#ifndef ALIGN_DOWN
#define ALIGN_DOWN(x, a) ((x) & ~((typeof(x))(a) - 1))
#endif
#ifndef ALIGN
#define ALIGN(x, a) (((x) + ((typeof(x))(a) - 1)) & ~((typeof(x))(a) - 1))
#endif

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

static inline void *ksu_kvmalloc_array(size_t n, size_t size, gfp_t flags)
{
    if (size != 0 && n > (~(size_t)0) / size)
        return NULL;
    return ksu_kvmalloc(n * size, flags);
}

#ifndef kvmalloc
#define kvmalloc(size, flags) ksu_kvmalloc(size, flags)
#endif
#ifndef kvzalloc
#define kvzalloc(size, flags) ksu_kvmalloc(size, (flags) | __GFP_ZERO)
#endif
#ifndef kvmalloc_array
#define kvmalloc_array(n, size, flags) ksu_kvmalloc_array(n, size, flags)
#endif
#ifndef kvcalloc
static inline void *ksu_kvcalloc(size_t n, size_t size, gfp_t flags)
{
    return ksu_kvmalloc_array(n, size, (flags) | __GFP_ZERO);
}
#define kvcalloc(n, size, flags) ksu_kvcalloc(n, size, flags)
#endif

#ifndef SECCOMP_ARCH_NATIVE_NR
#ifdef __NR_syscalls
#define SECCOMP_ARCH_NATIVE_NR __NR_syscalls
#else
#define SECCOMP_ARCH_NATIVE_NR 512
#endif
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

sched_re = re.compile(r'#include\s+<linux/sched/[a-zA-Z0-9_]+\.h>')
insert_re = re.compile(r'(#include\s+<linux/(?:module|kernel|version)\.h>\s*\n)')

for path in ksu_dir.rglob("*"):
    if path.suffix not in (".c", ".h") or path.name == "ksu_4_4_compat.h":
        continue
    text = path.read_text(encoding="utf-8", errors="ignore")
    orig = text

    text = sched_re.sub("#include <linux/sched.h>", text)
    text = text.replace("#include <uapi/linux/mount.h>", "#include <linux/mount.h>")
    text = re.sub(r'#include\s+<linux/minmax\.h>', '#include <linux/kernel.h>', text)
    text = re.sub(r'#include\s+<linux/bits\.h>', '#include <linux/kernel.h>', text)
    text = re.sub(r'#include\s+<linux/overflow\.h>', '#include <linux/kernel.h>', text)

    if path.suffix == ".c" and '#include "ksu_4_4_compat.h"' not in text:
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

stubs = {
    "infra/file_wrapper.c": """#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/types.h>
#include <linux/fs.h>
#include "../ksu_4_4_compat.h"
int ksu_file_wrapper_init(void) { return 0; }
""",
    "manager/pkg_observer.c": """#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/types.h>
#include <linux/fs.h>
#include "../ksu_4_4_compat.h"
int ksu_observer_init(void) { return 0; }
void ksu_observer_exit(void) {}
""",
    "feature/adb_root.c": """#include <linux/kernel.h>
#include <linux/module.h>
void ksu_adb_root_init(void) {}
void ksu_adb_root_exit(void) {}
""",
    "feature/selinux_hide.c": """#include <linux/kernel.h>
#include <linux/module.h>
void ksu_selinux_hide_init(void) {}
void ksu_selinux_hide_exit(void) {}
""",
    "sulog/event.c": """#include <linux/kernel.h>
#include <linux/module.h>
int ksu_sulog_events_init(void) { return 0; }
void ksu_sulog_events_exit(void) {}
""",
    "sulog/ksu.c": """#include <linux/kernel.h>
#include <linux/module.h>
void *ksu_sulog_get_queue(void) { return NULL; }
int ksu_compat_sulog(void) { return 0; }
void ksu_sulog_capture_sucompat(void) {}
void ksu_sulog_emit_pending(void) {}
""",
    "selinux/selinux.c": """#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/cred.h>
#include "../ksu_4_4_compat.h"
bool is_zygote(const struct cred *cred) { return false; }
bool is_init(const struct cred *cred) { return false; }
bool is_adbd(const struct cred *cred) { return false; }
int getenforce(void) { return 0; }
int setenforce(int val) { return 0; }
static int ksu_enforcing = 0;
int ksu_get_enforcing(void) { return ksu_enforcing; }
void ksu_set_enforcing(int enforce) { ksu_enforcing = enforce; }
int path_umount(void *path, int flags) { return 0; }
""",
    "selinux/rules.c": """#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/types.h>
#include "../ksu_4_4_compat.h"
#include "sepolicy.h"
int ksu_apply_sepolicy(void *new_pol, void *old_pol) { return -EOPNOTSUPP; }
struct selinux_policy *ksu_dup_sepolicy(struct selinux_policy *old_pol) { return NULL; }
void ksu_free_sepolicy(struct selinux_policy *pol) { }
int ksu_load_sepolicy(void) { return 0; }
int apply_kernelsu_rules(void) { return 0; }
void cache_sid(void) {}
void setup_ksu_cred(void) {}
""",
    "selinux/sepolicy.c": """#include <linux/kernel.h>
#include <linux/module.h>
#include "../ksu_4_4_compat.h"
/* Symbols defined in rules.c */
""",
    "supercall/perm.c": """#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/types.h>
#include "../ksu_4_4_compat.h"
int ksu_selinux_check_perm(void) { return 0; }
""",
}

for rel, content in stubs.items():
    p = ksu_dir / rel
    if p.exists():
        p.write_text(content, encoding="utf-8")
        print(f"Stubbed {rel}")

core_init = ksu_dir / "core/init.c"
if core_init.exists():
    ci_text = core_init.read_text(encoding="utf-8")
    marker = "/* KSU_4_4_EXTRA_STUBS */"
    if marker not in ci_text:
        ci_text += """

/* KSU_4_4_EXTRA_STUBS */
#include <linux/fs.h>
#include <linux/cred.h>
#include <linux/types.h>
#include <linux/seccomp.h>

/* SULOG */
void *ksu_sulog_get_queue(void) { return NULL; }
int ksu_compat_sulog(void) { return 0; }
void ksu_sulog_capture_sucompat(void) {}
void ksu_sulog_emit_pending(void) {}
void ksu_sulog_capture_root_execve(void) {}
void ksu_sulog_emit_grant_root(void) {}
int ksu_sulog_handle_compat_dump(void) { return 0; }

/* SELinux / security */
bool is_task_ksu_domain(const struct cred *cred) { return false; }
bool is_ksu_domain(void) { return false; }
void setup_selinux(const char *str, struct cred *cred) {}
void seccomp_filter_release(struct task_struct *tsk) {}
void ksu_selinux_hide_handle_post_fs_data(void) {}
void ksu_selinux_hide_drop_backup_if_unused(void) {}
void ksu_selinux_hide_handle_second_stage(void) {}
int handle_sepolicy(void __user *user_data, u64 data_len) { return -EOPNOTSUPP; }

/* Mount / namespace */
long __arm64_sys_close(const struct pt_regs *regs) { return 0; }
long __arm64_sys_unshare(const struct pt_regs *regs) { return 0; }
long __arm64_sys_setns(const struct pt_regs *regs) { return 0; }
int path_mount(void *dev_name, void *path, const char *type, unsigned long flags, void *data) { return 0; }

/* File wrapper */
u32 ksu_file_sid = 0;
int ksu_install_file_wrapper(int fd) { return -EOPNOTSUPP; }

/* Permission globals */
bool allowed_for_su(void) { return false; }
int always_allow = 0;
int only_root = 0;
int require_load_policy_perm = 0;
int manager_or_root = 0;
"""
        core_init.write_text(ci_text, encoding="utf-8")
        print("Injected full stubs into core/init.c")

al = ksu_dir / "policy/allowlist.c"
if al.exists():
    al_text = al.read_text(encoding="utf-8")
    al_text = re.sub(r'kernel_write\((\w+)\s*,\s*&([^,]+)\s*,', r'kernel_write(\1, (const char *)&\2,', al_text)
    al.write_text(al_text, encoding="utf-8")

ap = ksu_dir / "policy/app_profile.c"
if ap.exists():
    ap_text = ap.read_text(encoding="utf-8")
    ap_text = re.sub(r'^\s*group_info->gid\[i\]\s*=\s*kgid;\s*$', '        /* 4.4 */', ap_text, flags=re.MULTILINE)
    ap_text = ap_text.replace("group_info->gid[i]", "GROUP_AT(group_info, i)")
    ap_text = re.sub(r'^\s*atomic_set\(&current->seccomp\.filter_count,\s*0\);\s*$', '    /* 4.4 */', ap_text, flags=re.MULTILINE)
    ap.write_text(ap_text, encoding="utf-8")

ki = ksu_dir / "runtime/ksud_integration.c"
if ki.exists():
    ki_text = ki.read_text(encoding="utf-8")
    ki_text = ki_text.replace("copy_to_iter(KERNEL_SU_RC + ksu_rc_pos,", "copy_to_iter((void *)(KERNEL_SU_RC + ksu_rc_pos),")
    ki_text = ki_text.replace("copy_from_user_nofault(", "ksu_copy_from_user_nofault(")
    ki_text = ki_text.replace("copy_to_user_nofault(", "ksu_copy_to_user_nofault(")
    ki.write_text(ki_text, encoding="utf-8")

# Vá arch/arm64/Makefile cho external module
arm64_mk = pathlib.Path("arch/arm64/Makefile")
if arm64_mk.exists():
    mk_text = arm64_mk.read_text(encoding="utf-8")
    if "KBUILD_EXTMOD" not in mk_text:
        mk_text = re.sub(
            r'^(prepare:\s*vdso_prepare\s*\nvdso_prepare:\s*prepare0.*)$',
            r'ifeq ($(KBUILD_EXTMOD),)\n\1\nendif',
            mk_text,
            flags=re.MULTILINE
        )
        arm64_mk.write_text(mk_text, encoding="utf-8")
        print("Patched arch/arm64/Makefile for external module build")

# Vá module SUSFS
susfs_main = pathlib.Path("KernelSU-Next/kernel/susfs/susfs_main.c")
if susfs_main.exists():
    sm_text = susfs_main.read_text(encoding="utf-8")
    sm_text = re.sub(r'^\s*MODULE_IMPORT_NS\([^)]*\);\s*$', '/* MODULE_IMPORT_NS removed for 4.4 */', sm_text, flags=re.MULTILINE)
    susfs_main.write_text(sm_text, encoding="utf-8")
    print("Patched susfs_main.c for 4.4")

# Vô hiệu hóa susfs/lsm_hook.c
susfs_lsm = pathlib.Path("KernelSU-Next/kernel/susfs/lsm_hook.c")
if susfs_lsm.exists():
    susfs_lsm.write_text("""#include <linux/kernel.h>
#include <linux/module.h>
#include "../ksu_4_4_compat.h"
/* Disabled on Linux 4.4: hlist LSM hooks differ */
""", encoding="utf-8")
    print("Stubbed susfs/lsm_hook.c")

# Vô hiệu hóa susfs/susfs_kstat.c (không có statx / __NR_statx trên 4.4)
sk = pathlib.Path("KernelSU-Next/kernel/susfs/susfs_kstat.c")
if sk.exists():
    sk.write_text("""#include <linux/kernel.h>
#include <linux/module.h>
#include "../ksu_4_4_compat.h"
/* Disabled on Linux 4.4: no statx / __NR_statx */
""", encoding="utf-8")
    print("Stubbed susfs/susfs_kstat.c")

# Vô hiệu hóa susfs/sus_map.c (không có regs_set_return_value / struct proc_ops trên 4.4)
sus_map = pathlib.Path("KernelSU-Next/kernel/susfs/sus_map.c")
if sus_map.exists():
    sus_map.write_text("""#include <linux/kernel.h>
#include <linux/module.h>
#include "../ksu_4_4_compat.h"
/* Disabled on Linux 4.4 */
""", encoding="utf-8")
    print("Stubbed susfs/sus_map.c")

# Tắt kprobe hook để tránh bootloop trên kernel 4.4
ksu_c = ksu_dir / "core/ksu.c"
if ksu_c.exists():
    ksu_text = ksu_c.read_text(encoding="utf-8")
    ksu_text = ksu_text.replace("ksu_sucompat_init();", "/* ksu_sucompat_init(); disabled for 4.4 */")
    ksu_text = ksu_text.replace("ksu_ksud_init();", "/* ksu_ksud_init(); disabled for 4.4 */")
    ksu_text = ksu_text.replace("ksu_ksud_exit();", "/* ksu_ksud_exit(); disabled for 4.4 */")
    ksu_text = ksu_text.replace("ksu_sucompat_exit();", "/* ksu_sucompat_exit(); disabled for 4.4 */")
    ksu_c.write_text(ksu_text, encoding="utf-8")
    print("Disabled kprobe hooks in ksu.c for 4.4")

print("KernelSU 4.4 compat patch applied")
