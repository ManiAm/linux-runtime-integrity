# Inspecting Kernel Module Signing

A step-by-step guide to inspecting how kernel module signing works on your Ubuntu system. You will check the kernel's signing configuration, examine the trusted keyrings, and inspect the signatures on distribution-shipped modules. This lab is **read-only** — it only inspects the system and does not install packages, modify files, or change any settings. It is safe to run on any system.

> **Tested on:** Ubuntu 26.04 LTS (Resolute) with the stock `7.0.0-44-generic` kernel.


## Part 1: How Is the Kernel Configured for Module Signing?

Before looking at any modules, let's understand how the running kernel is configured. These settings were chosen **before the kernel was compiled** by Canonical (the company that builds Ubuntu). They are baked into the kernel binary and cannot be changed at runtime.

### What Is a Kernel Configuration?

Every Linux kernel is built from a configuration file (`.config`) that contains thousands of `CONFIG_*` options. These options control which features are enabled, which drivers are included, what security policies are enforced, and so on.

You never see this file during normal use — it was consumed during the kernel build. But Ubuntu ships a copy of the configuration at `/boot/config-$(uname -r)` so you can inspect which options were used.

### Check the Module Signing Options

Search the configuration file for module signing options:

```bash
grep CONFIG_MODULE_SIG /boot/config-$(uname -r)
```

The most important options in the output:

| Option                           | Value on Ubuntu           | What It Means |
|----------------------------------|---------------------------|---------------|
| `CONFIG_MODULE_SIG`              | `y` (enabled)             | The kernel can verify module signatures |
| `CONFIG_MODULE_SIG_ALL`          | `y` (enabled)             | All distribution modules were signed during the kernel build |
| `CONFIG_MODULE_SIG_SHA512`       | `y` (enabled)             | SHA-512 is the hash algorithm used for signing |
| `CONFIG_MODULE_SIG_HASH`         | `"sha512"`                | The hash algorithm name string (matches `SIG_SHA512` above) |
| `CONFIG_MODULE_SIG_KEY`          | `"certs/signing_key.pem"` | Default signing key path used during the kernel build |
| `CONFIG_MODULE_SIG_KEY_TYPE_RSA` | `y` (enabled)             | RSA is the signing key algorithm |
| `CONFIG_MODULE_SIG_FORMAT`       | `y` (enabled)             | Module binary format supports embedded signatures |
| `CONFIG_MODULE_SIG_FORCE`        | not set                   | **Permissive mode** — unsigned modules load but taint the kernel |

The important takeaway: Ubuntu enables module signing but does **not** enforce it by default. Unsigned modules are allowed to load — the kernel logs a warning and sets a taint flag, but does not block them.

### Check the Current Enforcement State

The kernel configuration tells you what was decided at compile time. But enforcement can also be activated at runtime through other mechanisms. Let's check the actual runtime state:

```bash
# Is signature enforcement active?
# "N" = permissive, "Y" = enforcing
cat /sys/module/module/parameters/sig_enforce

# What is the Lockdown state?
# If "integrity" or "confidentiality", unsigned modules are blocked regardless of sig_enforce
cat /sys/kernel/security/lockdown
```

On a default Ubuntu system without Secure Boot, you should see:

```
N
[none] integrity confidentiality
```

This means: permissive mode, no Lockdown — unsigned modules are allowed but will taint the kernel.

> **Why two checks?** `sig_enforce` and the Lockdown LSM are **independent** mechanisms. Either one can block unsigned modules on its own. If Secure Boot is active, Ubuntu enables Lockdown automatically, which enforces module signatures even if `sig_enforce` reads `N`. See [How Enforcement Is Enabled](02_kernel_module_signing.md#how-enforcement-is-enabled) for the full picture.

### Check the Kernel Taint State

The kernel tracks whether anything "unverified" has happened since boot. This is called the **taint state** — a bitmask where each bit records a specific kind of event:

```bash
cat /proc/sys/kernel/tainted
```

A fresh system returns `0` (no taint flags). If an unsigned module has been loaded at any point since boot, this value will be non-zero. The taint is permanent for the lifetime of the boot — it cannot be cleared without a reboot.



## Part 2: What Keys Does the Kernel Trust?

The kernel stores the public keys it trusts for module verification in **trusted keyrings** (see [Trusted Keyrings](02_kernel_module_signing.md#trusted-keyrings) for how these keyrings are populated and searched). Let's inspect them on a live system.

### List the Built-in Trusted Keys

These are the **public keys** baked into the kernel at compile time. Let's see what's on the keyring:

```bash
sudo keyctl list %:.builtin_trusted_keys
```

You should see output like:

```
5 keys in keyring:
687921388: ---lswrv     0     0 asymmetric: Build time autogenerated kernel key: bc1de7c2f3...
154986469: ---lswrv     0     0 asymmetric: Canonical Ltd. Kernel Module Signing: 88f752e560...
1016901881: ---lswrv    0     0 asymmetric: Canonical Ltd. Kernel Module Signing 2025 Kmod: 4627603d23...
929861248: ---lswrv     0     0 asymmetric: Canonical Ltd. Live Patch Signing: 14df34d1a8...
400590309: ---lswrv     0     0 asymmetric: Canonical Ltd. Live Patch Signing 2025 Kmod: d541cef61d...
```

Each entry is an `asymmetric` key object — a public key with metadata that the kernel extracted from an X.509 certificate at boot (the certificate itself is parsed and then freed). The corresponding private keys live on Canonical's build servers — they never ship with the kernel.

| Key                                      | Purpose |
|------------------------------------------|---------|
| **Build time autogenerated kernel key**  | Public key from the keypair Canonical generated during the kernel build — the private half signed all modules shipped with this kernel |
| **Canonical Ltd. Kernel Module Signing** | Canonical's official public keys for verifying signed modules |
| **Canonical Ltd. Live Patch Signing**    | Public keys for verifying kernel live patches (updates applied without rebooting) |

### List the Secondary Keyring

The secondary keyring links to the built-in keyring and can hold additional trusted keys (such as Machine Owner Keys enrolled via `mokutil`):

```bash
sudo keyctl list %:.secondary_trusted_keys
```

```
2 keys in keyring:
636570982: ---lswrv     0     0 keyring: .builtin_trusted_keys
803888894: ---lswrv     0     0 keyring: .machine
```

Notice that the secondary keyring contains **links** to other keyrings (`.builtin_trusted_keys` and `.machine`), not individual keys. When the kernel searches the secondary keyring, it automatically follows these links and also checks all keys in the built-in and machine keyrings.



## Part 3: Inspecting a Signed Distribution Module

Every `.ko` module shipped with Ubuntu is signed. Let's examine one to see what a signature looks like.

### View Signature Metadata

Pick a loaded module and inspect it with `modinfo`:

```bash
modinfo bridge | grep -E "filename|signer|sig_key|sig_hashalgo"
```

Expected output:

```
filename:       /lib/modules/7.0.0-44-generic/kernel/net/bridge/bridge.ko.zst
signer:         Build time autogenerated kernel key
sig_key:        58:65:7B:E6:AB:38:A8:BD:89:8E:2A:11:8B:13:AC:C7:2F:C5:17:DD
sig_hashalgo:   sha512
```

| Field          | What It Tells You |
|----------------|-------------------|
| `signer`       | The name embedded in the signing certificate — matches the "Build time autogenerated kernel key" we saw in the keyring |
| `sig_key`      | The key identifier (fingerprint) — you could match this against the keyring entries to confirm which key signed it |
| `sig_hashalgo` | The hash algorithm — SHA-512, matching `CONFIG_MODULE_SIG_SHA512=y` from Part 1 |

> **Caveat:** `modinfo` only shows what the signature *claims*. It does **not** verify whether the signature is cryptographically valid or whether the kernel trusts the signing key. The only real test is loading the module on a kernel with enforcement enabled.

### Note the Module Compression

Ubuntu compresses modules with `zstd` to save disk space:

```bash
ls /lib/modules/$(uname -r)/kernel/net/bridge/
```

```
bridge.ko.zst
```

The kernel transparently decompresses modules before loading and verifying them. The signature covers the uncompressed `.ko` content — compression does not affect signature verification.

### Try Another Module

You can inspect any loaded module the same way. List all currently loaded modules and pick one:

```bash
# List loaded modules
lsmod | head -10

# Inspect one (e.g., xt_conntrack)
modinfo xt_conntrack | grep -E "filename|signer|sig_key|sig_hashalgo"
```

All distribution modules should show the same `signer` and `sig_key` — they were all signed with the same build-time key.



## What's Next

Now that you understand how module signing is configured and what signed modules look like, the next lab walks you through building your own module, signing it, and testing signature enforcement.

---

[← Previous: Filesystem Integrity](06_filesystem_integrity.md) · [Next: Module Signing Build Lab →](08_module_signing_build_lab.md)
