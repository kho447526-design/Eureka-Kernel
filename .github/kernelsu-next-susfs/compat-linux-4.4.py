import pathlib
import re
import sys

if len(sys.argv) < 2:
    print("Usage: compat-linux-4.4.py <file>")
    sys.exit(1)

p = pathlib.Path(sys.argv[1])
if not p.exists():
    print(f"File not found: {p}")
    sys.exit(1)

text = p.read_text(encoding="utf-8")

# 1. Include compat header
if '#include "../ksu_4_4_compat.h"' not in text and \
   '#include "ksu_4_4_compat.h"' not in text:
    text = '#include "../ksu_4_4_compat.h"\n' + text

# 2. API renames
text = text.replace("in_compat_syscall()", "is_compat_task()")
text = text.replace("get_fs_pwd(current->fs, &pwd)",
                    "path_get(&current->fs->pwd); pwd = current->fs->pwd")

# 3. Chuyển hlist -> list cho LSM hooks (kernel 4.4 dùng list_head)
text = re.sub(r'\bhlist_for_each_entry_safe\s*\(', 'list_for_each_entry_safe(', text)
text = re.sub(r'\bhlist_for_each_entry\s*\(', 'list_for_each_entry(', text)
text = re.sub(r'\bhlist_entry\s*\(', 'list_entry(', text)
text = re.sub(r'\bhead->first\b', 'head->next', text)

# 4. Xóa dòng gán .prev / .pprev tay (list_add_tail tự nối danh sách)
text = re.sub(r'^\s*hook->list(?:\.list)?\.(?:prev|pprev)\s*=\s*[^;]+;\s*$',
              '/* 4.4: list_add_tail handles prev/next */', text, flags=re.MULTILINE)
text = re.sub(r'^\s*hook->prev\s*=\s*[^;]+;\s*$',
              '/* 4.4: list_add_tail handles prev/next */', text, flags=re.MULTILINE)
text = re.sub(r'^\s*hook->pprev\s*=\s*[^;]+;\s*$',
              '/* 4.4: list_add_tail handles prev/next */', text, flags=re.MULTILINE)

# 5. Xóa dòng gán .lsm (không có trên kernel 4.4)
text = re.sub(r'^\s*(?:hook|entry)->list\.lsm\s*=\s*[^;]+;\s*$',
              '/* 4.4: no .lsm field */', text, flags=re.MULTILINE)
text = re.sub(r'^\s*(?:hook|entry)->lsm\s*=\s*[^;]+;\s*$',
              '/* 4.4: no .lsm field */', text, flags=re.MULTILINE)

# 6. hlist_head -> list_head
text = text.replace("HLIST_HEAD(", "LIST_HEAD(")
text = text.replace("struct hlist_head", "struct list_head")

# 7. hlist add/del -> list add/del
text = text.replace("hlist_add_head_rcu", "list_add_tail_rcu")
text = text.replace("hlist_add_head", "list_add_tail")
text = text.replace("hlist_del_rcu", "list_del_rcu")
text = text.replace("hlist_del", "list_del")

p.write_text(text, encoding="utf-8")
print(f"KernelSU 4.4 compat patch applied to {p}")
