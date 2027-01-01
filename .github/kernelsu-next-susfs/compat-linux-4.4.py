import pathlib
import sys

if len(sys.argv) < 2:
    print("Usage: compat-linux-4.4.py <file>")
    sys.exit(1)

p = pathlib.Path(sys.argv[1])
if not p.exists():
    print(f"File not found: {p}")
    sys.exit(1)

text = p.read_text(encoding="utf-8")

if '#include "../ksu_4_4_compat.h"' not in text and \
   '#include "ksu_4_4_compat.h"' not in text:
    text = '#include "../ksu_4_4_compat.h"\n' + text

# Tương thích một số API mới trên kernel 4.4
text = text.replace("in_compat_syscall()", "is_compat_task()")
text = text.replace("get_fs_pwd(current->fs, &pwd)",
                    "path_get(&current->fs->pwd); pwd = current->fs->pwd")

p.write_text(text, encoding="utf-8")
print(f"KernelSU 4.4 compat patch applied to {p}")
