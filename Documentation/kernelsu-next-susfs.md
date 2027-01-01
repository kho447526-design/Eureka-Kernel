# KernelSU-Next v3.5.0 and SUSFS LKM

The separate `build-kernelsu-next.yml` workflow builds the R15-Next kernel with
KernelSU-Next v3.5.0 and builds the SUSFS Guard LKM from the same pinned
KernelSU-Next source. Existing workflows are unchanged.

Run the workflow from **Actions → Build Eureka kernel with KernelSU-Next v3.5.0
+ SUSFS LKM**, selecting `R15-Next` and either one device or `all`. It produces:

- A flashable AnyKernel3 ZIP containing the kernel.
- A KernelSU module ZIP containing `susfs_guard_lkm.ko`, which loads the SUSFS
  LKM during the post-fs-data boot stage.

Install the kernel ZIP first, then install the SUSFS module ZIP from the
KernelSU-Next Manager. The workflow pins the upstream v3.5.0 tag to commit
`11c5ff88ed5da6dde1ffef055335352a37c36ae6`. The older in-tree SUSFS integration
is disabled for this build to avoid loading both implementations.

The kernel release string is
`4.4.302-p6-NguyenKhanhHau-KernelSU-Next-3.5.0`.
