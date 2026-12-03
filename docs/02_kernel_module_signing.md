# Kernel Module Signing

## Why Kernel Modules Need Signing

The Linux kernel is modular. Most hardware drivers, filesystem implementations, and many subsystems are compiled as **loadable kernel modules** (`.ko` files) rather than built directly into the kernel image. These modules are loaded on demand — at boot time by the initramfs, or later by `udev`, `modprobe`, or manual `insmod` calls.

A kernel module runs with the **same privilege level as the kernel itself** — ring 0 on x86 (the CPU's most privileged execution level, with unrestricted access to all hardware and memory). A malicious kernel module can:

- Disable all security mechanisms (SELinux, AppArmor, audit)
- Hide processes, files, and network connections (rootkit)
- Intercept system calls
- Access any memory, any device, any credential

If an attacker can load a malicious kernel module, the entire operating system is compromised.

### Why Access Control Is Not Enough

Linux includes a basic safeguard: loading a module requires `CAP_SYS_MODULE`, a Linux capability that grants permission to load and unload kernel modules. In practice, only root (or processes explicitly granted this capability) can load modules. But root access is not an uncommon attacker achievement — a privilege escalation exploit, a compromised service running as root, or a supply-chain attack that places a malicious `.ko` file on disk can all lead there.

Kernel module signing addresses this by shifting the trust model: rather than relying on *who* is loading a module, the kernel cryptographically verifies *what* is being loaded. When enforcement is active, even root cannot load a module that lacks a valid signature from a trusted key.

## How Kernel Module Signing Works

Module signing is not a separate tool you install — it is **built into the Linux kernel build system itself**. When you compile the kernel (`make` / `make modules_install`), the same build process that produces the kernel and its modules can also generate signing keys, embed the public certificate into the kernel image, and sign every module automatically.

All of this is controlled through kernel configuration options (`CONFIG_MODULE_SIG*`):

| Option | What It Does |
|---|---|
| `CONFIG_MODULE_SIG` | Master switch — enables the module signing and verification machinery |
| `CONFIG_MODULE_SIG_FORCE` | Reject unsigned or unverifiable modules (without this, they are allowed but taint the kernel) |
| `CONFIG_MODULE_SIG_ALL` | Automatically sign every module during `make modules_install` |
| `CONFIG_MODULE_SIG_KEY` | Path to the signing key and certificate (default: `certs/signing_key.pem`) |
| `CONFIG_MODULE_SIG_KEY_TYPE_RSA` | Use RSA for the signing key (the default and most common choice) |
| `CONFIG_MODULE_SIG_KEY_TYPE_ECDSA` | Use ECDSA (NIST P-384) — smaller signatures, faster verification |
| `CONFIG_MODULE_SIG_SHA512` | Hash algorithm used when signing (also: `SHA256`, `SHA384`, `SHA3_256`, `SHA3_384`, `SHA3_512`) |
| `CONFIG_SYSTEM_TRUSTED_KEYS` | Additional trusted certificates to embed in the kernel beyond the primary signing key |
| `CONFIG_SECONDARY_TRUSTED_KEYRING` | Enable a secondary keyring that can hold runtime-enrolled certificates (e.g., MOK keys) |

> For a consolidated, copy-paste-ready configuration snippet, see [Kernel Configuration Reference](#kernel-configuration-reference).

The step-by-step sections below show how these options work together during the build and boot process:

<img src="../pics/sign-steps.png" alt="segment" width="850">

> The full facility is documented in the [kernel documentation](https://docs.kernel.org/admin-guide/module-signing.html).

### Step 1: Generate Signing Key Pair

Before building the kernel, a key pair is generated and a certificate is created from the public key:

- **Private key** — used to sign modules. Must be protected. Can be a file on disk, or a reference to a key inside an [HSM (Hardware Security Module)](https://github.com/ManiAm/HSM) via a PKCS#11 URI.

- **Public key** — the other half of the key pair, used to verify signatures.

- **X.509 certificate** — created from the public key by wrapping it with metadata (subject name, issuer, validity period) and signing the whole package. The certificate is what gets embedded into the kernel — not the raw public key — because the metadata allows the kernel to identify and manage the key.

**Auto-generated keys.** When `CONFIG_MODULE_SIG_KEY` retains its default value and no signing key already exists, the kernel build system automatically generates a private key and a self-signed X.509 certificate using the parameters in `certs/x509.genkey`.

By default, the generated key is a 4096-bit RSA key with a certificate validity period of 36,500 days (approximately 100 years), as specified in `certs/Makefile`. Both the private key and the certificate are stored together in `certs/signing_key.pem`. If this file is preserved and relevant build inputs remain unchanged, the existing key is reused across builds.

### Step 2: Embed the Public Certificate in the Kernel

During kernel compilation (building `vmlinux`), the public certificate associated with `CONFIG_MODULE_SIG_KEY` is embedded directly in the kernel binary. Additional certificates can be included through `CONFIG_SYSTEM_TRUSTED_KEYS`.

These certificates sit inside the kernel binary as raw data. When the system boots and the kernel starts, it reads those embedded certificates and loads them into an in-memory keyring called `.builtin_trusted_keys`. This keyring is what the kernel actually searches when it needs to verify a module signature. In other words: the certificates are **stored** in the binary, but the keyring is the **runtime lookup table** the kernel uses.

> Depending on kernel configuration and distribution policy, additional trusted certificates may be available through other keyrings (see [Trusted Keyrings](#trusted-keyrings) below).

> **Note:** This step occurs during the kernel build (`make vmlinux`), before module signing. The public key must be present inside the kernel image so it can verify module signatures at load time.

### Step 3: Sign Modules

When `CONFIG_MODULE_SIG_ALL=y` is set, the build system automatically signs every module during `make modules_install`.

#### Build System Signing Order

For each module, the build system performs these steps in a fixed order:

1. Copies the module to the installation directory
2. Strips debug information (if configured via `INSTALL_MOD_STRIP`)
3. Signs the module
4. Compresses the module (if configured)

This order matters — signing must happen after stripping (which modifies the binary) and before compression.

#### The `sign-file` Tool

The signing step invokes:

```
scripts/sign-file <hash_algo> <private_key> <public_cert> <module.ko>
```

This tool:

1. Reads the complete unsigned module binary
2. Generates a detached [CMS (PKCS#7)](https://www.rfc-editor.org/rfc/rfc5652) signature using the private key and the selected hash algorithm
3. Appends the CMS signature, a metadata trailer, and a magic marker string to the end of the `.ko` file

> **Note:** The build system signs the installed copy of the module, not the original `.ko` in the build directory. For external (out-of-tree) modules, signing failures do not cause `modules_install` to fail — successful installation alone does not guarantee that an external module was signed.

#### Signed Module Layout

The result is a signed `.ko` file with the following layout:

<img src="../pics/signed-module.png" alt="segment" width="500">

A kernel module is an **ELF** (Executable and Linkable Format) relocatable object — compiled code with symbols and relocation information, but not a standalone executable. The signature and its metadata are appended **outside** the ELF structure, after the original binary content.

The **magic marker** at the very end tells the kernel that signature data is present (though it says nothing about whether the signature is valid). The **CMS signature** identifies the signer but does not carry the full X.509 certificate — the kernel must already possess the corresponding public key in one of its trusted keyrings.

### Step 4: Verify at Load Time

When the kernel loads a module (via the `init_module()` or `finit_module()` system calls), it reads from the end of the file, starting at the magic marker: it parses the metadata trailer, extracts the CMS signature, and verifies it against the original ELF content using the kernel's trusted keyrings and applicable revocation policies.

If signature verification succeeds, the module proceeds through the remaining loading checks (kernel version compatibility, symbol resolution, other security policies). If verification fails, the behavior depends on the failure reason and the enforcement mode.


## Trusted Keyrings

A **keyring** is a kernel-managed collection that can hold references to cryptographic keys, other key objects, and even other keyrings. In the context of module signing, the trusted keyrings primarily contain **asymmetric public keys** derived from X.509 certificates. Here is how a certificate becomes a key in a keyring:

1. **X.509 certificates** are the **input** — they are embedded in the kernel binary at compile time, loaded from firmware or MOK at boot, or imported at runtime.

2. The kernel **parses** each certificate and **extracts** the public key plus metadata (subject name, key identifiers, algorithm info, and certificate authentication data).

3. The extracted **public key and metadata** are stored in the keyring as an `asymmetric` key object — the certificate itself is then freed.

<img src="../pics/keyring.png" alt="segment" width="850">

The keyring never holds private keys.

### System Keyrings

The kernel maintains several keyrings, each populated from a different source. Their existence depends on kernel configuration:

| Keyring                   | What goes in it                                               | Populated when | Requires |
|---------------------------|---------------------------------------------------------------|---|---|
| `.builtin_trusted_keys`   | Public keys from certificates compiled into the kernel image  | At boot — parsed from the kernel binary | `CONFIG_SYSTEM_TRUSTED_KEYRING` (selected by module signing) |
| `.secondary_trusted_keys` | Additional trusted public keys, plus links to other keyrings  | At or after boot — by the kernel or userspace tools | `CONFIG_SECONDARY_TRUSTED_KEYRING` |
| `.machine`                | Machine-owner keys (MOK) — only if the firmware signals trust via `MokListTrustedRT` | At boot — from UEFI MOK variables | `CONFIG_INTEGRITY_MACHINE_KEYRING` |
| `.platform`               | Platform-provided keys (e.g., from UEFI firmware `db`)        | At boot — from UEFI variables | `CONFIG_INTEGRITY_PLATFORM_KEYRING` |
| `.blacklist`              | Revoked or explicitly distrusted keys and hashes              | At boot and runtime | `CONFIG_SYSTEM_BLACKLIST_KEYRING` |

> **Important:** In the upstream kernel, `.platform` is **not** used for module signature verification — it serves other purposes such as kexec image verification. Enrolling a certificate in the UEFI `db` does not automatically make it trusted for loading kernel modules. Distribution kernels may differ.

> **Note on MOK:** MOK certificates are loaded into `.machine` only when `CONFIG_INTEGRITY_MACHINE_KEYRING` is enabled **and** the firmware sets `MokListTrustedRT` to indicate these keys should be kernel-trusted. Otherwise, MOK certificates may go into `.platform` or not be loaded at all, depending on distribution policy.

### Keyring Hierarchy and Search Order

These keyrings form a hierarchy through **links** — a keyring can contain a link to another keyring, like a folder containing a shortcut to another folder. During module signature verification, the kernel performs a **single recursive search** starting from one entry-point keyring, following all links to reach nested keyrings.

When `CONFIG_SECONDARY_TRUSTED_KEYRING` is enabled (the common case in distribution kernels), the search starts at `.secondary_trusted_keys`:

```
  Module signature verification starts here
                    │
                    ▼
  ┌──────────────────────────────────────┐
  │       .secondary_trusted_keys        │  ◄── entry point
  │                                      │
  │  • any runtime-added keys            │
  │  • link ──► .builtin_trusted_keys    │
  │  • link ──► .machine (if configured) │
  └──────┬───────────────────┬───────────┘
         │                   │
         ▼                   ▼
  ┌────────────────┐  ┌──────────────────┐
  │  .builtin_     │  │  .machine        │
  │  trusted_keys  │  │  (if configured) │
  │                │  │                  │
  │  • compiled-in │  │  • MOK keys from │
  │    public keys │  │    UEFI firmware │
  └────────────────┘  └──────────────────┘
```

The kernel searches the entire hierarchy in **one recursive call** — it does not try one keyring, fail, then try another. `.secondary_trusted_keys` is the **superset** that encompasses `.builtin_trusted_keys` through its link. Trust can also be established through a **certificate chain**: if a module is signed by an intermediate key that chains back to a key in the trusted keyring, the signature is accepted.

If `CONFIG_SECONDARY_TRUSTED_KEYRING` is not enabled, the kernel searches `.builtin_trusted_keys` directly.

> **Note:** `.platform` is never searched for module signatures. `.blacklist` is checked separately, **before** the trust search — any key found there causes immediate rejection. Distribution-specific patches may alter which keyrings participate in module verification. The behavior described here reflects the upstream kernel implementation.


## Enforcement Modes

The kernel supports two enforcement modes that control what happens when a module's signature is missing, untrusted, or invalid:

- **Permissive mode** — the default when `CONFIG_MODULE_SIG_FORCE` is not set. The kernel *prefers* signed modules but does not strictly require them. Unsigned or unverifiable modules are still loaded, though the kernel marks itself as "tainted" to record that something unverified is running.

- **Restrictive mode** — enabled by `CONFIG_MODULE_SIG_FORCE=y`, the `module.sig_enforce=1` boot parameter, or the Lockdown LSM. The kernel *requires* a valid signature from a trusted key. Modules that fail verification are refused outright.

The table below shows how each mode handles specific module conditions:

| Module Condition | Permissive Mode | Restrictive Mode |
|---|---|---|
| Valid signature from a trusted key | ✅ Loaded | ✅ Loaded |
| Unsigned (no signature present) | ⚠️ Loaded, kernel tainted | ❌ Rejected |
| Signing key unavailable or untrusted | ⚠️ Loaded, kernel tainted | ❌ Rejected |
| Unsupported cryptographic algorithm | ⚠️ Loaded, kernel tainted | ❌ Rejected |
| Signing certificate revoked (blacklisted) | ❌ **Rejected** | ❌ Rejected |
| Signature fails cryptographic verification | ❌ **Rejected** | ❌ Rejected |
| Malformed or unparseable signature | ❌ **Rejected** | ❌ Rejected |

Notice an important distinction: even in permissive mode, the kernel **rejects** modules whose signature is present but invalid (revoked, cryptographically wrong, or malformed). Only the *absence* of a signature — or the inability to locate the signing key — is tolerated. In other words, "unsigned" and "badly signed" are treated very differently: an unsigned module triggers a warning (taint), while a bad signature is a hard error.

> **What is a tainted kernel?** When the kernel loads something it cannot fully vouch for, it sets a *taint flag* — a persistent marker visible in logs and crash reports. The flag `E` specifically means "unsigned module was loaded." Many hardware and software vendors will not investigate bug reports from tainted kernels, because the unverified code makes root-cause analysis unreliable.

### How Enforcement Is Enabled

There are four independent ways to switch the kernel from permissive to restrictive mode. Any one of them is sufficient — if *any* one is active, the kernel enforces, regardless of what the others say.

| Mechanism | Where you set it | When it takes effect | Can it be turned off later? |
|---|---|---|---|
| `CONFIG_MODULE_SIG_FORCE=y` | Kernel config (at compile time) | Permanent from first boot | No — baked into the kernel binary |
| `module.sig_enforce=1` | Kernel command line (bootloader) | At boot | No — once the kernel starts, it stays on |
| `/sys/module/module/parameters/sig_enforce` | Sysfs file (write `1` at runtime) | Immediately | No — once set to `1`, it cannot be reset to `0` |
| Kernel Lockdown LSM | Automatic, based on Secure Boot state | At boot | No — controlled by firmware/shim policy |

Because these mechanisms are independent, checking just one can be misleading. For example, `/sys/module/module/parameters/sig_enforce` might read `0`, yet the Lockdown LSM could still be rejecting unsigned modules because the system booted with Secure Boot active.

## Key Management Strategies

The private signing key is the most security-sensitive part of the module signing system — anyone who possesses it can sign any module, and the kernel will accept that module as trusted. Protecting this key is therefore just as important as the signing mechanism itself.

There are four common strategies, ranging from quick-and-easy development setups to production-hardened configurations:

| Strategy        | Private key lives…                          | Best for                      | Key reusable across builds? |
|-----------------|---------------------------------------------|-------------------------------|---|
| Auto-generated  | `certs/signing_key.pem` on the build server | Development / testing         | Yes (if file is kept) |
| Persistent file | A PEM file you manage on the build server   | Small teams, controlled infra | Yes |
| HSM-backed      | Inside the HSM hardware (non-exportable)    | Production                    | Yes |
| Ephemeral       | In memory during the build, then destroyed  | Maximum isolation             | No |

### 1. Auto-generated key (default)

When you build the kernel without providing a key, the build system creates one for you at `certs/signing_key.pem`. This is convenient for **development and testing** but the key sits as a plain file on the build machine. If you use this approach, delete or securely relocate the private key once signing is complete — leaving it on disk is a risk.

### 2. Persistent file-based key

You create your own key pair once, store the PEM file securely on the build server, and point `CONFIG_MODULE_SIG_KEY` at it. The same key is reused across builds, so any kernel that trusts the corresponding certificate will accept modules signed by it. This works well for **small teams with controlled build infrastructure**, but the key is only as safe as the server it lives on.

### 3. HSM-backed key

The private key is generated *inside* a Hardware Security Module and marked as non-exportable — it can never be copied out. When the build system needs to sign a module, it sends data to the HSM, the HSM performs the cryptographic operation internally, and returns the signature. The build system handles everything else (CMS envelope construction, appending the signature to the `.ko` file).

This is the recommended approach for **production environments**. Setting it up requires:

- A working OpenSSL PKCS#11 integration (provider for OpenSSL 3.x, engine for older versions)
- A PKCS#11 URI that references both the private key and its X.509 certificate (set via `CONFIG_MODULE_SIG_KEY`)
- Authentication to the HSM, typically provided via the `KBUILD_SIGN_PIN` environment variable

For comprehensive coverage of HSM-backed signing for module keys, IMA, EVM, kexec, and dm-verity — including key rotation and compromise recovery — see [Platform Integrity Keys](https://github.com/ManiAm/HSM/blob/master/docs/03_hsm_platform_integrity_keys.md) in the [HSM](https://github.com/ManiAm/HSM) project.

> **Practical concern:** A typical distribution kernel build produces **2,000–4,000+ modules**. The standard `scripts/sign-file` tool signs one module per invocation, and each invocation against a PKCS#11 token pays a fixed initialization cost (token init, PIN verification, session setup) of **25–36 seconds** — regardless of how fast the actual cryptographic operation is. That overhead adds up quickly:
>
> | Modules | One-at-a-time | Bulk mode (single session) |
> |---------|---------------|----------------------------|
> | 50      | ~24 minutes   | ~3 min 17 s                |
> | 802     | ~6 h 28 min   | ~42 min                    |
>
> Cloud HSMs are much faster per operation (AWS CloudHSM: ~2,000 RSA-2048 signs/sec; Azure Cloud HSM: ~1,100 signs/sec), but the PKCS#11 session setup overhead still dominates when `sign-file` is invoked once per module. A [bulk signing patch](https://lists.openwall.net/linux-kernel/2026/10/09/985) (`-b` flag for `scripts/sign-file`) was proposed in October 2026 to eliminate this overhead by reusing a single PKCS#11 session across all modules. An alternative approach under development — [hash-based module integrity](https://lwn.net/Articles/1100026/) — avoids per-module signing entirely by embedding a Merkle tree of module hashes in the kernel image, so only the root of trust needs to be signed. Until one of these lands upstream, HSM-backed signing of large module sets requires careful build-time planning.

### 4. Ephemeral key

A fresh key pair is generated for each build and **destroyed immediately after signing**. This gives the strongest build-to-build isolation: even if one key is somehow compromised, only the modules from that single build are affected. The trade-off is that you cannot sign additional modules later (e.g., DKMS modules rebuilt when a new driver is needed) because the key no longer exists.

> **Note:** Regardless of which key strategy you choose, modules must still satisfy kernel ABI and version compatibility requirements — a valid signature alone does not guarantee a module will load.

## Signing Modules After Build

Not every module is signed during the kernel build. You may need to sign a module yourself in situations like:

- **Third-party or out-of-tree modules** — for example, NVIDIA GPU drivers, VirtualBox kernel modules, or any module built with DKMS (Dynamic Kernel Module Support, a framework that automatically rebuilds modules when a new kernel is installed).

- **Modules rebuilt or patched after the initial kernel build** — a bug fix or configuration change that produces a new `.ko` file invalidates any previous signature.

- **Separate build and signing systems** — in some organizations, one team builds the modules and a different team (or an automated signing service) signs them.

In all these cases, you use the same `scripts/sign-file` tool that the build system uses internally:

```bash
scripts/sign-file <hash_algo> <private_key> <public_cert> <module>
```

For example, to sign a module called `my_module.ko` with SHA-256:

```bash
scripts/sign-file sha256 /path/to/private_key.pem /path/to/public_cert.x509 my_module.ko
```

> **Important: ordering matters.** The signature covers the exact bytes of the `.ko` file. If you strip debug symbols (which changes the binary) *after* signing, the signature becomes invalid. If you compress the module *before* signing, `sign-file` cannot parse it. The correct order is always: **strip → sign → compress**.

### Inspecting a signed module

You can examine a module's signature metadata with `modinfo`:

```bash
modinfo my_module.ko
```

Or query individual fields:

```bash
modinfo -F signer my_module.ko         # who signed it
modinfo -F sig_key my_module.ko        # key identifier
modinfo -F sig_hashalgo my_module.ko   # hash algorithm used
```

> **Caveat:** `modinfo` only shows what the signature *claims* (signer name, key ID, algorithm). It does **not** verify whether the signature is cryptographically valid or whether the running kernel trusts the signing certificate. The only real test is loading the module on a kernel with enforcement enabled.

## What Distributions Ship

Most Linux distributions **enable** module signature verification (`CONFIG_MODULE_SIG=y`) but **do not** compile in strict enforcement (`CONFIG_MODULE_SIG_FORCE` is not set). This means that, by default, unsigned modules are allowed — they just taint the kernel.

Strict enforcement kicks in automatically when **Secure Boot is active**. Distributions detect the Secure Boot state at boot and activate the [Lockdown LSM](03_kernel_lockdown_and_kexec.md), which — among other things — blocks unsigned modules. So the same distribution kernel behaves differently depending on the firmware:

| Distribution | Secure Boot **off** | Secure Boot **on** |
|---|---|---|
| Debian / Ubuntu | ⚠️ Permissive — unsigned modules taint the kernel | ❌ Restrictive — enforcement via Lockdown LSM |
| Fedora / RHEL | ⚠️ Permissive — unsigned modules taint the kernel | ❌ Restrictive — enforcement via Lockdown LSM |
| SUSE / openSUSE | ⚠️ Permissive — unsigned modules taint the kernel | ❌ Restrictive — enforcement via Lockdown LSM |
| Custom kernel with `CONFIG_MODULE_SIG_FORCE=y` | ❌ Restrictive — always enforced | ❌ Restrictive — always enforced |

> **Note:** Actual behavior depends on the kernel version, distribution patches, shim validation state, and Lockdown LSM configuration. The table above reflects common defaults.

**What about third-party modules?** Drivers like NVIDIA, VirtualBox, or anything built through DKMS are not signed by the distribution. To use them on a Secure Boot system, you need to sign them with your own key and enroll that key's certificate as a **Machine Owner Key (MOK)**. The kernel then trusts modules signed by your MOK just as it trusts modules signed by the distribution. See the [Trusted Keyrings](#trusted-keyrings) section above for how MOK certificates reach the kernel.

## Kernel Configuration Reference

The [overview table](#how-kernel-module-signing-works) earlier in this document lists the key configuration options and what each one does. The annotated snippet below presents the same options in a ready-to-use `.config` format with practical comments — suitable for pasting into a defconfig or reviewing alongside `make menuconfig`.

> **Note:** The options below reflect recent upstream Linux kernels. Available algorithms and defaults may differ across kernel versions and distributions. ML-DSA support in particular is a recent addition that also requires OpenSSL 3.5 or newer.

```
# ──────────────────────────────────────────────
# 1. Enable loadable module support
# ──────────────────────────────────────────────
# Without this, the kernel cannot load .ko files at all.
CONFIG_MODULES=y

# ──────────────────────────────────────────────
# 2. Enable module signature verification
# ──────────────────────────────────────────────
# Turns on the signing/verification machinery.
CONFIG_MODULE_SIG=y

# Reject any module that is unsigned or fails verification (restrictive mode).
# Without this, unsigned modules are still loaded but taint the kernel (permissive mode).
CONFIG_MODULE_SIG_FORCE=y

# Automatically sign every module during "make modules_install".
# If disabled, you must sign modules manually with scripts/sign-file.
CONFIG_MODULE_SIG_ALL=y

# ──────────────────────────────────────────────
# 3. Choose the signing key algorithm
# ──────────────────────────────────────────────
# RSA is the most widely used. Pick ONE of the following:
CONFIG_MODULE_SIG_KEY_TYPE_RSA=y
# CONFIG_MODULE_SIG_KEY_TYPE_ECDSA    — NIST P-384 elliptic-curve (smaller, faster)
# CONFIG_MODULE_SIG_KEY_TYPE_MLDSA_*  — ML-DSA 44/65/87 (post-quantum, experimental)

# ──────────────────────────────────────────────
# 4. Choose the hash algorithm used when signing
# ──────────────────────────────────────────────
# This only affects signing. The kernel can *verify* signatures made with
# any supported hash, regardless of which one is selected here.
# Pick ONE (upstream default is SHA-512):
CONFIG_MODULE_SIG_SHA512=y
# CONFIG_MODULE_SIG_SHA256 is not set
# CONFIG_MODULE_SIG_SHA384 is not set
# CONFIG_MODULE_SIG_SHA3_256 is not set
# CONFIG_MODULE_SIG_SHA3_384 is not set
# CONFIG_MODULE_SIG_SHA3_512 is not set

# ──────────────────────────────────────────────
# 5. Signing key location
# ──────────────────────────────────────────────
# Path to the PEM file containing the private key and certificate.
# If this file does not exist, the build system auto-generates one (see Step 1).
CONFIG_MODULE_SIG_KEY="certs/signing_key.pem"
# For HSM-backed signing, use a PKCS#11 URI instead of a file path:
#   CONFIG_MODULE_SIG_KEY="pkcs11:token=MyHSM;object=kernel-modsign"

# ──────────────────────────────────────────────
# 6. Additional trusted certificates
# ──────────────────────────────────────────────
# Extra certificate files to embed in the kernel image.
# Leave empty if only the auto-generated or primary key is used.
CONFIG_SYSTEM_TRUSTED_KEYS=""

# ──────────────────────────────────────────────
# 7. Secondary trusted keyring
# ──────────────────────────────────────────────
# Creates the .secondary_trusted_keys keyring (see Trusted Keyrings above).
# Most distributions enable this.
CONFIG_SECONDARY_TRUSTED_KEYRING=y
```

### Checking your system's configuration

You can inspect your running system with the following commands:

```bash
# 1. What module signing options were compiled into this kernel?
grep CONFIG_MODULE_SIG /boot/config-$(uname -r)

# 2. Is Secure Boot active?
mokutil --sb-state

# 3. Is module signature enforcement enabled?
#    "1" = enforcing, "0" = permissive (but Lockdown may still block — see note below)
cat /sys/module/module/parameters/sig_enforce

# 4. What is the kernel lockdown state?
#    "none", "integrity", or "confidentiality"
#    If "integrity" or "confidentiality", unsigned modules are blocked
cat /sys/kernel/security/lockdown

# 5. What certificates does the kernel trust for module verification?
sudo keyctl list %:.builtin_trusted_keys
sudo keyctl list %:.secondary_trusted_keys
```

> **Tip:** Remember that `sig_enforce` and the Lockdown LSM are independent (see [How Enforcement Is Enabled](#how-enforcement-is-enabled) above). If `sig_enforce` reads `0` but `lockdown` reads `integrity`, unsigned modules are still blocked.

## Relationship to the Chain of Trust

While [kernel image signing](https://github.com/ManiAm/secure-boot) (via UEFI Secure Boot) ensures the kernel itself is authentic before execution begins, module signing extends that chain of trust into the running operating system — ensuring that code loaded into the kernel after boot is also authenticated.

| Property | Kernel Image Signing | Kernel Module Signing |
|---|---|---|
| Binary format | PE/COFF (EFI executable) | ELF relocatable object |
| Signature format | Authenticode | Detached CMS/PKCS#7 |
| Signature location | PE Attribute Certificate Table | Appended to the module file |
| Verifier | UEFI firmware, shim, or bootloader | Running Linux kernel |
| Trust source | Secure Boot databases and bootloader policy | Kernel trusted keyrings |
| Verification time | Before kernel execution | At module load time |
| Signing tool | `sbsign`, `pesign` | `scripts/sign-file` |

Together, these two mechanisms form a continuous chain of trust — from firmware through the bootloader to the running kernel and every module it loads. This chain is only as strong as its weakest link: module signing achieves its security goal when enforcement is active and the signing keys are properly protected.

---

[← Previous: Introduction](01_introduction.md) · [Next: Kernel Lockdown and kexec →](03_kernel_lockdown_and_kexec.md)
