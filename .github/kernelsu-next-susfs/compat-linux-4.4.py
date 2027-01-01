#!/usr/bin/env python3
import sys
from pathlib import Path


if len(sys.argv) != 2:
    raise SystemExit("usage: compat-linux-4.4.py PATH_TO_LSM_HOOK_C")

path = Path(sys.argv[1])
source = path.read_text()

if "ksu_lsm_hook_legacy" in source:
    raise SystemExit(f"{path} already contains the Linux 4.4 compatibility path")

helper = r'''#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 10, 0)
static int ksu_lsm_hook_legacy(struct ksu_lsm_hook *hook, void *target)
{
    unsigned long heads_addr;
    unsigned long heads_size = sizeof(struct security_hook_heads);
    struct list_head *head;
    struct list_head *head_end;
    struct security_hook_list *entry;
    struct security_hook_list *selected_entry = NULL;
    struct list_head *selected_head = NULL;
    void **selected_slot = NULL;
    void *selected_origin = NULL;
    bool inserted = false;
    int ret;

    heads_addr = find_kernel_symbol_exact("security_hook_heads");
    if (!heads_addr) {
        pr_err("lsm_hook: failed to resolve security_hook_heads\n");
        return -ENOENT;
    }
    if (!kallsyms_lookup_size_offset(heads_addr, &heads_size, NULL))
        pr_warn("lookup head size failed\n");

    head = (struct list_head *)heads_addr;
    head_end = (struct list_head *)(heads_addr + heads_size);
    for (; head < head_end; head++) {
        list_for_each_entry (entry, head, list) {
            void **slot = (void **)((char *)entry + hook->hook_offset);
            void *current_origin = READ_ONCE(*slot);
            int i;

            for (i = 0; i < ksu_lsm_hook_count; i++) {
                if (ksu_lsm_hook_entries[i].hook->replacement == current_origin) {
                    current_origin = ksu_lsm_hook_entries[i].hook->original;
                    break;
                }
            }
            if (current_origin == hook->replacement)
                return -EALREADY;
            if (current_origin == target) {
                selected_entry = entry;
                selected_slot = slot;
                selected_origin = current_origin;
                break;
            }
        }

        if (!selected_entry)
            continue;
        if (hook->offset) {
            head += hook->offset;
            if (head < (struct list_head *)heads_addr || head >= head_end)
                return -EINVAL;

            list_for_each_entry (entry, head, list) {
                void **slot = (void **)((char *)entry + hook->hook_offset);

                if (READ_ONCE(*slot) == hook->replacement)
                    return -EALREADY;
            }

            if (!list_empty(head)) {
                selected_entry = list_first_entry(head, struct security_hook_list, list);
                selected_slot = (void **)((char *)selected_entry + hook->hook_offset);
                selected_origin = READ_ONCE(*selected_slot);
            } else {
                selected_entry = &hook->list;
                selected_head = head;
                hook->list.head = head;
                *(void **)((char *)selected_entry + hook->hook_offset) = hook->replacement;
                selected_origin = NULL;
                inserted = true;
            }
        }
        break;
    }

    if (!selected_entry) {
        pr_err("lsm_hook: target %s not found in head %s\n", hook->target_name,
               hook->head_name ?: "unknown");
        return -ENOENT;
    }

    ret = ksu_lsm_hook_track(hook);
    if (ret)
        return ret;

    if (inserted) {
        list_add_rcu(&hook->list.list, selected_head);
    } else {
        ret = ksu_lsm_hook_patch_slot(selected_slot, hook->replacement);
        if (ret) {
            ksu_lsm_hook_untrack(hook);
            return -EFAULT;
        }
    }

    hook->entry = selected_entry;
    hook->original = selected_origin;
    return 0;
}
#endif

'''

declarations = '''#else
    unsigned long heads_addr;
    struct hlist_head *head;
    struct security_hook_list *selected_entry = NULL;
    void **selected_slot = NULL;
    void *selected_origin = NULL;
#endif'''
replacement_declarations = '''#elif LINUX_VERSION_CODE < KERNEL_VERSION(4, 10, 0)
    struct list_head *head;
    struct security_hook_list *selected_entry = NULL;
    void **selected_slot = NULL;
    void *selected_origin = NULL;
#else
    unsigned long heads_addr;
    struct hlist_head *head;
    struct security_hook_list *selected_entry = NULL;
    void **selected_slot = NULL;
    void *selected_origin = NULL;
#endif'''
if source.count(declarations) != 1:
    raise SystemExit("could not uniquely locate the legacy hook declarations")
source = source.replace(declarations, replacement_declarations, 1)

hook_marker = "int ksu_lsm_hook(struct ksu_lsm_hook *hook)\n{"
if source.count(hook_marker) != 1:
    raise SystemExit("could not uniquely locate ksu_lsm_hook()")
source = source.replace(hook_marker, helper + hook_marker, 1)

hook_branch = '''#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
    if (!scalls_addr) {'''
if source.count(hook_branch) != 1:
    raise SystemExit("could not uniquely locate the modern LSM hook branch")

target_log = '''    pr_info("target: 0x%lx %pSb\\n", (unsigned long)target, target);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)'''
if source.count(target_log) != 1:
    raise SystemExit("could not uniquely locate the LSM hook implementation branches")
source = source.replace(
    target_log,
    '''    pr_info("target: 0x%lx %pSb\\n", (unsigned long)target, target);

#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 10, 0)
    ret = ksu_lsm_hook_legacy(hook, target);
    if (ret)
        goto out_unlock;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)''',
    1,
)

unhook_marker = "void ksu_lsm_unhook(struct ksu_lsm_hook *hook)\n{\n    void **slot;"
if source.count(unhook_marker) != 1:
    raise SystemExit("could not uniquely locate ksu_lsm_unhook()")
source = source.replace(
    unhook_marker,
    "void ksu_lsm_unhook(struct ksu_lsm_hook *hook)\n{\n"
    "    void **slot;\n"
    "    bool inserted = false;",
    1,
)

unhook_branch = '''#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
    slot = (void **)((char *)hook->entry + hook->hook_offset);
#else
    if (hook->entry == &hook->list) {'''
unhook_branch_replacement = '''#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
    slot = (void **)((char *)hook->entry + hook->hook_offset);
#elif LINUX_VERSION_CODE < KERNEL_VERSION(4, 10, 0)
    if (hook->entry == &hook->list && !hook->original) {
        list_del_rcu(&hook->list.list);
        inserted = true;
    } else {
        slot = (void **)((char *)hook->entry + hook->hook_offset);
    }
#else
    if (hook->entry == &hook->list) {'''
if source.count(unhook_branch) != 1:
    raise SystemExit("could not uniquely locate the legacy unhook branch")
source = source.replace(unhook_branch, unhook_branch_replacement, 1)

unhook_start = source.index(unhook_marker.split("\n")[0])
unhook = source[unhook_start:]
restore_call = "    if (ksu_lsm_hook_patch_slot(slot, hook->original)) {"
if unhook.count(restore_call) != 1:
    raise SystemExit("could not uniquely locate the unhook restore call")
unhook = unhook.replace(
    restore_call,
    "    if (!inserted && ksu_lsm_hook_patch_slot(slot, hook->original)) {",
    1,
)
source = source[:unhook_start] + unhook

path.write_text(source)
