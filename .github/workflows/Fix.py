#!/usr/bin/env python3
import pathlib
import re
import sys

COMPAT_HEADER = """#ifndef __KSU_LINUX_4_4_COMPAT_H
#define __KSU_LINUX_4_4_COMPAT_H

#include <linux/version.h>
#include <linux/compiler.h>
#include <linux/module.h>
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
#include <asm/unistd.h>
#include <asm/pgtable.h>
#include <asm/cacheflush.h>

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

#ifndef SECCOMP_ARCH_NATIVE_NR
#ifdef __NR_syscalls
#define SECCOMP_ARCH_NATIVE_NR __NR_syscalls
#else
#define SECCOMP_ARCH_NATIVE_NR 512
#endif
#endif

typedef unsigned int __poll_t;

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

#ifndef untagged_addr
#define untagged_addr(addr) (addr)
#endif

#ifndef TWA_RESUME
#define TWA_RESUME true
#endif

#ifndef ktime_get_boottime_ns
#define ktime_get_boottime_ns() ktime_to_ns(ktime_get_boottime())
#endif

#ifndef strscpy
#define strscpy(dst, src, size) strlcpy(dst, src, size)
#endif

#ifndef __user
#define __user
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

#ifndef __flush_icache_range
#define __flush_icache_range(start, end) flush_icache_range(start, end)
#endif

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

#endif /* __KSU_LINUX_4_4_COMPAT_H */
"""


def disable_func(src: str, func_name: str) -> str:
    m = re.search(rf'^[ \t]*static\b[^\n;]*\b{func_name}\s*\(', src, flags=re.MULTILINE)
    if not m:
        return src
    line_start = m.start()
    brace_start = src.find("{", m.end())
    if brace_start == -1:
        return src
    depth = 0
    pos = brace_start
    while pos < len(src):
        if src[pos] == "{":
            depth += 1
        elif src[pos] == "}":
            depth -= 1
            if depth == 0:
                return src[:line_start] + "#if 0\n" + src[line_start:pos + 1] + "\n#endif\n" + src[pos + 1:]
        pos += 1
    return src


def patch_file_wrapper(fw_path: pathlib.Path) -> None:
    if not fw_path.exists():
        return
    fw_text = fw_path.read_text(encoding="utf-8")
    fw_text = fw_text.replace("return orig->f_op->iopoll(kiocb, spin);", "return -EOPNOTSUPP;")

    for fn in [
        "ksu_wrapper_iopoll",
        "ksu_wrapper_iterate_shared",
        "ksu_wrapper_copy_file_range",
        "ksu_wrapper_remap_file_range",
        "ksu_wrapper_fadvise",
    ]:
        fw_text = disable_func(fw_text, fn)

    unsupported_ops = r'(iopoll|iterate_shared|mmap_supported_flags|copy_file_range|remap_file_range|fadvise)'
    fw_text = re.sub(rf'\bp->ops\.{unsupported_ops}\s*=[^;]+;', '', fw_text, flags=re.DOTALL)
    fw_text = re.sub(rf'^\s*\.{unsupported_ops}\s*=.*$', '', fw_text, flags=re.MULTILINE)
    fw_path.write_text(fw_text, encoding="utf-8")


def patch_ksu_tree(ksu_dir: pathlib.Path) -> None:
    (ksu_dir / "ksu_4_4_compat.h").write_text(COMPAT_HEADER, encoding="utf-8")
    sched_re = re.compile(r'#include\s+<linux/sched/[a-zA-Z0-9_]+\.h>')

    for path in ksu_dir.rglob("*"):
        if path.suffix not in (".c", ".h") or path.name == "ksu_4_4_compat.h":
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        orig = text

        text = sched_re.sub("#include <linux/sched.h>", text)
        text = text.replace("#include <uapi/linux/mount.h>", "#include <linux/mount.h>")

        if path.suffix == ".c" and '#include "ksu_4_4_compat.h"' not in text:
            rel_depth = len(path.relative_to(ksu_dir).parts) - 1
            prefix = "../" * rel_depth if rel_depth > 0 else ""
            text = f'#include "{prefix}ksu_4_4_compat.h"\n' + text

        text = text.replace(
            "get_fs_pwd(current->fs, &pwd)",
            "path_get(&current->fs->pwd); pwd = current->fs->pwd",
        )
        text = text.replace("in_compat_syscall()", "is_compat_task()")

        if text != orig:
            path.write_text(text, encoding="utf-8")

    patch_file_wrapper(ksu_dir / "infra/file_wrapper.c")


def main() -> int:
    target = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path("KernelSU-Next/kernel")
    if target.is_file():
        ksu_dir = target.parent.parent
    else:
        ksu_dir = target
    patch_ksu_tree(ksu_dir)
    print(f"Patched KernelSU-Next tree at {ksu_dir} for Linux 4.4")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
