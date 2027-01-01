#!/system/bin/sh

MODDIR="${0%/*}"
MODULE="$MODDIR/susfs_guard_lkm.ko"

if [ ! -f "$MODULE" ]; then
	echo "SUSFS Guard LKM: module not found at $MODULE" >&2
	exit 1
fi

insmod "$MODULE"
