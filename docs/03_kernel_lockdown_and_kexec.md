# Kernel Lockdown and kexec

## Protecting the Running Kernel

Even with [module signing](02_kernel_module_signing.md) enabled, there are many other ways to modify a running kernel: writing to `/dev/mem`, loading unsigned code via `kexec`, modifying MSR (Model-Specific) registers, overriding ACPI tables, or using the `iopl()`/`ioperm()` system calls to access I/O ports directly. If any of these paths are open, an attacker with root access can bypass module signature enforcement entirely.

### What Lockdown Does

The **Lockdown LSM** (Linux Security Module) closes these gaps. It is a kernel security module that restricts operations which could compromise the integrity or confidentiality of the running kernel. It was merged into the mainline kernel in version 5.4 (November 2019).

Lockdown operates in one of three levels — think of them as "off", "protect against modification", and "protect against modification *and* information leaks":

| State               | What It Enforces |
|---------------------|------------------|
| **none**            | Lockdown is off. No additional restrictions — other kernel security mechanisms (SELinux, module signing, etc.) still apply. |
| **integrity**       | Blocks operations that could modify the running kernel (e.g., writing to kernel memory, loading unsigned modules). |
| **confidentiality** | Everything in `integrity`, plus blocks operations that could read sensitive kernel data (e.g., `/proc/kcore`, tracing). |

#### Checking and Setting the Lockdown State

The current state is exposed through `securityfs` — a small virtual filesystem the kernel uses to publish security information:

```bash
cat /sys/kernel/security/lockdown
# Output: [none] integrity confidentiality
#         The brackets show the current active state
```

You can **escalate** (increase) the level at runtime, but you can **never lower** it — this is a one-way operation:

```bash
# Move from "none" to "integrity"
echo integrity | sudo tee /sys/kernel/security/lockdown

# Move from "integrity" to "confidentiality"
echo confidentiality | sudo tee /sys/kernel/security/lockdown

# Trying to go back to "none" will fail — this is by design
```

Lockdown can also be set at boot time through the kernel command line:

```bash
lockdown=integrity          # or lockdown=confidentiality
```

> **Why one-way?** If an attacker gains root, the first thing they would try is disabling security restrictions. By making Lockdown one-way, the kernel ensures that once protections are active, they cannot be turned off — not even by root. The restriction lasts for the lifetime of the running kernel. A reboot starts a fresh kernel instance, which applies its configured default.

### What Gets Blocked

#### Integrity Mode

When Lockdown is in `integrity` mode, it blocks interfaces that could let userspace tamper with the running kernel. The table below lists the main ones — each represents a different way that someone with root access could otherwise modify kernel code or data:

| Blocked Operation | What It Is | Why Lockdown Blocks It |
|---|---|---|
| Loading unsigned kernel modules | Kernel modules are plugins that run inside the kernel with full privileges (ring 0) | A malicious module has unrestricted access to everything — memory, devices, credentials |
| `kexec_load()` system call | The legacy interface that loads a new kernel into memory for execution (see [kexec section](#kexec-signing) below) | Accepts raw memory buffers with no signature check — an attacker could load any code |
| `/dev/mem` access | A special file that provides direct read/write access to physical memory | An attacker could overwrite kernel code or data structures directly |
| Raw PCI BAR access | PCI Base Address Registers let software talk directly to hardware devices | A device can be instructed to DMA (Direct Memory Access) — writing directly into kernel memory |
| `iopl()` / `ioperm()` system calls (x86) | System calls that grant a process direct access to hardware I/O ports | Direct port access can reconfigure hardware in ways that compromise the kernel |
| MSR register writes (x86) | Model-Specific Registers are special CPU registers that control processor behavior | Writing to them can alter security-relevant CPU settings |
| ACPI table overrides | ACPI tables describe hardware to the OS and can contain AML — a low-level bytecode that the kernel interprets | Malicious AML code runs inside the kernel during table processing |
| Unsafe `debugfs` operations | `debugfs` is a virtual filesystem that exposes kernel internals for debugging | Writable or memory-mappable files can modify kernel state. Some read-only files remain accessible. |
| Hibernation (suspend-to-disk) | The kernel saves its entire memory image to disk and restores it on resume | The saved image could be modified on disk before the system resumes, loading tampered kernel state |

> **Note:** `/dev/kmem` (a legacy interface for direct access to kernel virtual memory) was removed from upstream Linux in version 5.13 and is no longer relevant on modern kernels.

#### Confidentiality Mode

Confidentiality mode includes all the integrity restrictions above, plus blocks operations that could **read** sensitive kernel data. Even if an attacker cannot modify the kernel, being able to inspect its memory can reveal cryptographic keys, credentials, and internal addresses useful for further attacks:

| Blocked Operation | What It Is | Why Lockdown Blocks It |
|---|---|---|
| `/proc/kcore` access | A virtual file that presents kernel memory as if it were a core dump | Allows reading the contents of kernel memory, exposing secrets and internal state |
| Kprobes | A dynamic tracing mechanism that hooks into kernel functions at runtime | Can inspect function arguments and return values — including sensitive data passing through the kernel |
| Certain BPF operations | BPF (Berkeley Packet Filter) is a framework for running small programs inside the kernel | With sufficient privileges, BPF programs can read arbitrary kernel memory |
| Restricted perf events | The `perf` subsystem collects performance data from the CPU and kernel | Some events expose kernel addresses and execution patterns useful for bypassing KASLR |
| Tracefs access | A virtual filesystem (`/sys/kernel/tracing`) that provides detailed kernel execution traces | Traces can reveal internal kernel control flow and data |
| Kernel debugger memory reads | Interfaces used by kernel debuggers (e.g., `kdb`, `kgdb`) to inspect memory | Debugger access can read any kernel memory location |

> The definitive source for which operations are classified as integrity vs. confidentiality is the `enum lockdown_reason` in [`include/linux/security.h`](https://github.com/torvalds/linux/blob/master/include/linux/security.h).

### How Lockdown Relates to Secure Boot

If [Secure Boot](https://github.com/ManiAm/secure-boot/blob/master/docs/01_secure_boot.md) verified the firmware and bootloader, and the bootloader verified the kernel, it would make no sense to then let root modify the kernel at runtime — that would undermine the entire verified chain. For this reason, many distributions tie Lockdown to Secure Boot: when Secure Boot is active, Lockdown is automatically enabled.

| Distribution | Auto-enables Lockdown with Secure Boot? |
|---|---|
| Ubuntu / Debian | Yes — enters `integrity` mode automatically |
| Fedora / RHEL | Yes — enters `integrity` mode automatically |
| SUSE / openSUSE | Yes — enters `integrity` mode automatically |
| Arch Linux | No — not configured by default |
| Unmodified upstream kernel | No — Lockdown must be configured separately |

How it works: during boot, the kernel obtains the platform's Secure Boot state and applies its security policy accordingly. The [shim](https://github.com/ManiAm/secure-boot/blob/master/docs/01_secure_boot.md#the-shim-bootloader) bootloader may participate in establishing the Secure Boot state, but the Linux kernel itself is what activates and enforces Lockdown.

> **Important:** This automatic activation is **distribution-specific** behavior — it is not part of the upstream Linux kernel. In an unmodified upstream kernel, Lockdown is controlled independently through kernel configuration (`CONFIG_LOCK_DOWN_KERNEL_FORCE_*`), the kernel command line (`lockdown=`), or the `securityfs` interface at runtime.

The flow on a distribution with automatic activation looks like this:

```
UEFI Secure Boot verifies the EFI boot target
    │
    ▼
Boot chain verifies the kernel (shim → GRUB → kernel)
    │
    ▼
Kernel starts → distribution-specific code detects Secure Boot was active
    │
    ▼
Lockdown LSM enters "integrity" mode automatically
    │
    ├── Unsigned modules blocked
    ├── kexec_load() blocked
    ├── /dev/mem blocked
    └── ... (all integrity-mode restrictions enforced)
```

### Kernel Configuration

```
CONFIG_SECURITY=y                               # Enable the security subsystem
CONFIG_SECURITY_LOCKDOWN_LSM=y                  # Enable the Lockdown LSM
CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y            # Initialize early in boot

# Default enforcement level (compile-time):
# CONFIG_LOCK_DOWN_KERNEL_FORCE_NONE is not set
CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY=y       # Always start in integrity mode
# CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY is not set
```

| Option | Purpose |
|---|---|
| `SECURITY_LOCKDOWN_LSM` | Compiles Lockdown support into the kernel |
| `SECURITY_LOCKDOWN_LSM_EARLY` | Initializes Lockdown early enough to enforce restrictions on early boot parameters |
| `LOCK_DOWN_KERNEL_FORCE_NONE` | No Lockdown enforcement by default |
| `LOCK_DOWN_KERNEL_FORCE_INTEGRITY` | Forces integrity mode at kernel initialization |
| `LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY` | Forces confidentiality mode at kernel initialization |

> **Note:** If early initialization (`LOCKDOWN_LSM_EARLY`) is not enabled, ensure that `lockdown` is included in `CONFIG_LSM` or the `lsm=` boot parameter so the module is loaded.

## kexec Signing

### The Problem

Normally, loading a new kernel means rebooting the machine: the firmware powers up, runs Secure Boot checks, launches the bootloader, and the bootloader loads the kernel. `kexec` is a shortcut — it lets a running Linux kernel load and start a new kernel directly, skipping the firmware and bootloader entirely. This is useful for fast reboots (avoiding slow firmware initialization) and kernel crash dumps (`kdump`), but it has a critical security implication: **kexec bypasses the normal firmware-driven boot process, including UEFI Secure Boot.**

This means none of the firmware's signature checks run. If `kexec` is left unsecured, an attacker with root access can:

- Load a kernel with all security features disabled (no Lockdown, no SELinux, no IMA, no module signature enforcement)
- Load a kernel that does not verify the firmware, TPM, or any trust chain
- Effectively undo every security measure the current kernel enforces

The good news: the running kernel can extend the chain of trust by verifying the next kernel's signature itself before allowing the transition (see [Securing kexec](#securing-kexec) below).

### Two System Calls

Linux provides two interfaces for kexec:

| System Call | Introduced | Security | How It Works |
|---|---|---|---|
| `kexec_load()` | Linux 2.6.13 | **Unsafe** — loads raw memory segments | The caller provides userspace-prepared memory segments. The kernel has no built-in mechanism to verify what is being loaded. This is the original (legacy) interface. |
| `kexec_file_load()` | Linux 3.17 | **Can be secured** — loads from a file descriptor | The caller provides file descriptors for the kernel image and initramfs. The kernel parses the image internally and can verify its signature before executing it. |

Both system calls require the `CAP_SYS_BOOT` capability. Both *load* the next kernel into memory — actual execution happens later through `reboot(LINUX_REBOOT_CMD_KEXEC)`, or automatically during a crash for a preloaded crash kernel.

### Securing kexec

A secure kexec configuration:

1. **Disable the legacy `kexec_load()`** — set `CONFIG_KEXEC` to `n`
2. **Enable the file-based `kexec_file_load()`** — set `CONFIG_KEXEC_FILE=y`
3. **Require a valid signature** — set `CONFIG_KEXEC_SIG=y` and `CONFIG_KEXEC_SIG_FORCE=y`
4. **Enable the appropriate image verifier** — e.g., `CONFIG_KEXEC_BZIMAGE_VERIFY_SIG=y` for x86 bzImage format

```
# Disable legacy (unsafe) kexec
# CONFIG_KEXEC is not set

# Enable file-based (secure) kexec
CONFIG_KEXEC_FILE=y

# PE/COFF signature verification support (required dependencies)
CONFIG_SIGNED_PE_FILE_VERIFICATION=y
CONFIG_SYSTEM_TRUSTED_KEYRING=y

# Require valid signature on kexec'd kernel
CONFIG_KEXEC_SIG=y
CONFIG_KEXEC_SIG_FORCE=y

# Enable bzImage signature verification (x86)
CONFIG_KEXEC_BZIMAGE_VERIFY_SIG=y

# Optional: additional keyrings for trusted certificates
CONFIG_SECONDARY_TRUSTED_KEYRING=y      # Runtime-enrolled trusted certificates
CONFIG_INTEGRITY_PLATFORM_KEYRING=y     # Keys from UEFI firmware
```

With this configuration, `kexec_file_load()` will only accept kernel images that are signed by a key the running kernel trusts (in the built-in, secondary, or platform keyring). If Lockdown is in `integrity` mode, the legacy `kexec_load()` is blocked entirely.

> **Alternative: Disable kexec entirely.** If the system does not require fast reboot or kdump functionality, the simplest policy is to disable both interfaces:
> ```
> # CONFIG_KEXEC is not set
> # CONFIG_KEXEC_FILE is not set
> ```

### How the Kernel Verifies a kexec'd Image

The following represents the upstream x86 PE signature verification path (`kimage_validate_signature()` in `kernel/kexec_file.c`):

```
kexec_file_load() called with kernel image file descriptor
    │
    ▼
Kernel reads the image from the file descriptor
    │
    ▼
Kernel checks for a PE/COFF signature (Authenticode)
    │
    ├── Signature found → verify against keyrings:
    │   │
    │   │   1. Try .secondary_trusted_keys (falls back to .builtin_trusted_keys)
    │   │   2. If -ENOKEY, retry against .platform keyring (if enabled)
    │   │
    │   ├── Valid signature   → proceed with kexec
    │   └── Verification fails → error (see codes below)
    │
    └── No signature found → returns -ENODATA
        │
        ├── CONFIG_KEXEC_SIG_FORCE=y → reject
        ├── Lockdown integrity mode  → reject (-EPERM)
        └── Neither enforced → allow (kernel logs a warning)
```

For background on how the kernel's trusted keyrings are structured and searched, see [Trusted Keyrings](02_kernel_module_signing.md#trusted-keyrings) in the module signing guide.

**Possible error codes from signature verification:**

| Error | Meaning |
|---|---|
| `ENODATA` | No signature present in the image |
| `ENOKEY` | No suitable trusted verification key found in any keyring |
| `EKEYREJECTED` | Cryptographic signature verification failed |
| `ELIBBAD` | Malformed or unparseable PE image |
| `EPERM` | Operation denied by security policy (e.g., Lockdown) |

### Scope of kexec Signature Verification

Kernel signature verification authenticates the **next kernel image only** — it does **not** automatically authenticate a separately supplied initramfs or kernel command line. The `kexec_file_load()` system call handles the kernel image, initramfs, and command-line buffer as separate inputs:

```
kexec_file_load() inputs:
    │
    ├── Kernel image     → signature verified (if configured)
    ├── Initramfs        → NOT automatically verified by kexec
    └── Command line     → NOT automatically verified by kexec
```

This is the same class of problem as the [initramfs gap](https://github.com/ManiAm/secure-boot/blob/master/docs/01_secure_boot.md) in the boot chain. Additional integrity mechanisms — such as [IMA](04_ima.md) appraisal of the initramfs and trusted boot-parameter policies — may be required to fully preserve the chain of trust across a kexec transition.

## Checking Your System

You can inspect Lockdown and kexec status on a running system:

```bash
# 1. What is the current Lockdown state?
cat /sys/kernel/security/lockdown
# Output: [none] integrity confidentiality

# 2. What Lockdown options were compiled into this kernel?
grep -E "LOCKDOWN|LOCK_DOWN" /boot/config-$(uname -r)

# 3. Is kexec enabled? Which interfaces?
grep KEXEC /boot/config-$(uname -r)

# 4. Is Secure Boot active? (may trigger automatic Lockdown on some distributions)
mokutil --sb-state
```

> **Tip:** Even if the Lockdown state reads `none`, the kernel may still enforce module signature verification through `CONFIG_MODULE_SIG_FORCE` or `module.sig_enforce=1` — these are independent mechanisms. See [Enforcement Modes](02_kernel_module_signing.md#enforcement-modes) for details.

## References

- [`security/lockdown/lockdown.c`](https://github.com/torvalds/linux/blob/master/security/lockdown/lockdown.c) — Lockdown implementation and one-way escalation
- [`include/linux/security.h`](https://github.com/torvalds/linux/blob/master/include/linux/security.h) — `enum lockdown_reason` (integrity vs. confidentiality classifications)
- [`security/lockdown/Kconfig`](https://github.com/torvalds/linux/blob/master/security/lockdown/Kconfig) — Lockdown build configuration
- [`kernel/kexec_file.c`](https://github.com/torvalds/linux/blob/master/kernel/kexec_file.c) — kexec signature verification and enforcement
- [`crypto/asymmetric_keys/verify_pefile.c`](https://github.com/torvalds/linux/blob/master/crypto/asymmetric_keys/verify_pefile.c) — Authenticode PE/COFF verification
- [`certs/system_keyring.c`](https://github.com/torvalds/linux/blob/master/certs/system_keyring.c) — Trusted keyring selection and fallback logic
- [`kernel_lockdown(7)`](https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html) — General Lockdown documentation

---

[← Previous: Kernel Module Signing](02_kernel_module_signing.md) · [Next: IMA →](04_ima.md)
