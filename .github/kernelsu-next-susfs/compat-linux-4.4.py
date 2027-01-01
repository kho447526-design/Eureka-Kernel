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

# 1. Đảm bảo include compat header
if '#include "../ksu_4_4_compat.h"' not in text and \
   '#include "ksu_4_4_compat.h"' not in text:
    text = '#include "../ksu_4_4_compat.h"\n' + text

# 2. Thay thế API không có trên kernel 4.4
text = text.replace("in_compat_syscall()", "is_compat_task()")
text = text.replace("get_fs_pwd(current->fs, &pwd)",
                    "path_get(&current->fs->pwd); pwd = current->fs->pwd")

# 3. Chuyển hlist LSM hooks -> list LSM hooks (kernel 4.4 dùng list_head)
#    Thay macro duyệt:
text = re.sub(r'\bhlist_for_each_entry\s*\(', 'list_for_each_entry(', text)
text = re.sub(r'\bhlist_for_each_entry_safe\s*\(', 'list_for_each_entry_safe(', text)
text = re.sub(r'\bhlist_entry\s*\(', 'list_entry(', text)

#    Thay tên trường trong struct security_hook_list: .list (list_head) giữ nguyên,
#    nhưng các tham chiếu .list.pprev / .list.next / .list.first cần đổi:
#    - head->first -> head->next
#    - ->pprev bị bỏ (list_head không có pprev)
text = text.replace("head->first", "head->next")
text = text.replace("->pprev", "->prev")

#    Thay kiểu con trỏ head cho phù hợp
text = text.replace("struct hlist_head *head", "struct list_head *head")
text = text.replace("struct hlist_node *", "struct list_head *")

#    Gán hook->list.head = head -> hook->list = *head hoặc bỏ (kernel 4.4 không có .head)
#    Với list_head, security_hook_list chỉ chứa struct list_head list;
#    ta không cần gán .head nữa.
text = re.sub(r'hook->list\.head\s*=\s*head\s*;', '/* 4.4: list_head has no .head */', text)

# 4. Một số chỗ dùng hlist_add_head / hlist_del_rcu -> list_add_tail / list_del_rcu
text = text.replace("hlist_add_head_rcu", "list_add_tail_rcu")
text = text.replace("hlist_add_head", "list_add_tail")
text = text.replace("hlist_del_rcu", "list_del_rcu")
text = text.replace("hlist_del", "list_del")

# 5. Khởi tạo danh sách head (hlist_head -> list_head)
text = text.replace("HLIST_HEAD(", "LIST_HEAD(")
text = text.replace("struct hlist_head", "struct list_head")

p.write_text(text, encoding="utf-8")
print(f"KernelSU 4.4 compat patch applied to {p}")
