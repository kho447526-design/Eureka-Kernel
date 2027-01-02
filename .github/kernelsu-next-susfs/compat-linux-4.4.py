import pathlib
import sys

if len(sys.argv) < 2:
    print("Usage: compat-linux-4.4.py <file>")
    sys.exit(1)

p = pathlib.Path(sys.argv[1])
if not p.exists():
    print(f"File not found: {p}")
    sys.exit(1)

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

#endif
"""

ksu_dir = pathlib.Path("KernelSU-Next/kernel")
(ksu_dir / "ksu_4_4_compat.h").write_text(compat_header, encoding="utf-8")

text = p.read_text(encoding="utf-8")
if '#include "../ksu_4_4_compat.h"' not in text and \
   '#include "ksu_4_4_compat.h"' not in text:
    text = '#include "../ksu_4_4_compat.h"\n' + text

text = text.replace("in_compat_syscall()", "is_compat_task()")
text = text.replace("get_fs_pwd(current->fs, &pwd)",
                    "path_get(&current->fs->pwd); pwd = current->fs->pwd")

p.write_text(text, encoding="utf-8")
print(f"KernelSU 4.4 compat patch applied to {p}")
