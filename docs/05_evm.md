# EVM (Extended Verification Module)

## The Problem EVM Solves

Recall that IMA stores its integrity data in the `security.ima` extended attribute. Other security extended attributes live alongside it — `security.selinux` (SELinux labels) and `security.capability` (Linux capabilities). Standard inode metadata like owner, group, and permissions also plays a role in the security model. If an attacker can modify any of these, the security model breaks down.

Consider an attacker who boots the machine from a USB drive and has direct access to the disk. They could:

1. Modify `/usr/bin/sshd`
2. Recompute its hash
3. Replace `security.ima` with the new hash
4. Change `security.selinux` to a more permissive label

IMA hash-based appraisal would not catch step 3 — the new hash matches the modified file. And nothing we have covered so far protects the SELinux label in step 4. This is the gap EVM fills.


## What EVM Does

EVM adds a **cryptographic seal** over a file's security-related extended attributes and selected inode metadata (such as owner, group, and permissions). It computes a single value (either an HMAC or a digital signature) covering all of these together, and stores the result in a new extended attribute called `security.evm`. If any of the protected fields are modified, the seal breaks and verification fails.

<img src="../pics/evm-protection.png" alt="EVM protection overview — cryptographic seal over security metadata" width="850">

EVM is not just a helper for IMA — it also has its own kernel hooks that **prevent unauthorized changes** to security metadata at runtime. For example, if a process tries to change a file's SELinux label, EVM can detect that the change would invalidate the seal and block it.

### What EVM Protects

The exact list depends on kernel configuration and which security modules are enabled:

| Protected Attribute      | What It Is |
|--------------------------|------------|
| `security.ima`           | IMA file hash or signature |
| `security.selinux`       | SELinux security label |
| `security.apparmor`      | AppArmor security label |
| `security.capability`    | Linux capabilities (e.g., allowing a binary to bind to privileged ports without being root) |
| `security.SMACK64`       | Smack security label |
| File uid, gid, mode      | The file's owner, group, and permission bits |
| Inode number, generation | Filesystem-internal identifiers — **excluded** from portable signatures (see [below](#portable-vs-regular-signatures)) |
| Filesystem UUID          | Identifies which filesystem the file lives on — **excluded** from portable signatures |

> **Not protected by EVM:** File contents (that is [IMA's](04_ima.md) job), filenames, and file timestamps.


## Two Modes: How Does EVM Seal the Metadata?

EVM can create its seal in two ways. The right choice depends on one question: **do the protected files ever change after deployment?**

### HMAC Mode — For Files That Change

Think of HMAC mode like a tamper-evident sticker that you can peel off and re-apply — but only if you know the secret code.

EVM uses a symmetric key to compute an **HMAC** (a keyed hash) over all the protected attributes and stores the result in `security.evm`. This key is typically sealed inside a [TPM](https://github.com/ManiAm/TPM), which only releases it if the system booted through the expected trust chain. During boot, the kernel loads the key from the TPM into its own memory and uses it from that point on.

This protects against **offline tampering** — an attacker who boots from a USB drive cannot forge a valid HMAC because the TPM will not release the key. However, it does **not** protect against a compromised kernel at runtime, since the kernel already holds the key in memory and could recompute valid HMACs on its own.

HMAC mode works well for files that change. When a protected attribute changes legitimately (for example, a package manager updates a binary), the kernel automatically recomputes the HMAC — no manual step needed.

> **Note:** A software-managed master key can be used instead of a TPM, but a TPM is recommended.

### Digital Signature Mode — For Immutable Files

Think of this mode like a wax seal — anyone can inspect it, but only the authority can create one.

A private key (kept **off** the system) signs the protected attributes. The kernel verifies using the corresponding public key. This protects against both **offline and runtime tampering** — even a compromised kernel cannot forge new signatures because the private key is not on the system.

The tradeoff is that files **cannot change**. If any protected attribute changes, the signature becomes invalid and only the holder of the private key can create a new one. This mode is best for files that do not change after deployment — binaries, kernel modules, shared libraries.

### Comparison

| | HMAC Mode | Digital Signature Mode |
|---|---|---|
| **Cryptography** | Symmetric (shared key) | Asymmetric (private/public key pair) |
| **Key location** | Inside the running kernel | Private key kept off the system |
| **Protects against** | Offline tampering | Offline + runtime tampering |
| **Can files change?** | Yes — kernel re-seals automatically | No — only the signer can update |
| **Best for** | Files that change (config updates, package installs) | Immutable deployments (signed OS images, read-only root) |

### Portable vs. Regular Signatures

When using digital signature mode, EVM offers two variants. The difference is **what gets included in the signed data**.

A **regular signature** includes the file's inode number, inode generation, and filesystem UUID. These identifiers are unique to one specific disk and filesystem. If you sign a file on a build server and copy it to a different machine, these identifiers change and the signature breaks.

A **portable signature** excludes those identifiers. This makes it possible to sign files on one system and deploy them to many others — which is how most real-world signing workflows operate (a build server signs packages, and many target machines verify them).

|                                     | Regular Signature     | Portable Signature |
|-------------------------------------|-----------------------|---|
| **Includes inode / filesystem IDs** | Yes                   | No |
| **Can move between filesystems?**   | No — signature breaks | **Yes** |
| **Typical use**                     | Files signed and verified on the same system | Signed software distribution (build server → many targets) |

> **Security note:** EVM digital signatures prevent forgery without the signing key. However, this assumes the running kernel itself is trustworthy. Neither IMA nor EVM can protect against a kernel that has already been compromised — that is what [Secure Boot](https://github.com/ManiAm/secure-boot), [Kernel Module Signing](02_kernel_module_signing.md), and [Kernel Lockdown](03_kernel_lockdown_and_kexec.md) are for.


## How EVM Works with IMA

When both IMA and EVM are enabled, file access goes through a **two-step verification**: EVM checks the metadata first, then IMA checks the file content. If the metadata has been tampered with, there is no point checking the file — access is denied immediately.

```
Process attempts to access a file
    │
    ▼
IMA policy rule matches → appraisal triggered
    │
    ▼
Step 1: EVM checks the metadata seal (security.evm)
    │
    │  HMAC mode:      recompute HMAC with the kernel's key,
    │                   compare with the stored value
    │  Signature mode:  verify the digital signature against
    │                   the EVM public key
    │
    ├── Seal broken → DENY access (metadata was tampered with)
    │
    └── Seal valid → continue to Step 2
        │
        ▼
Step 2: IMA checks the file content (security.ima)
    │
    │  Hash mode:      recompute the file's hash, compare
    │  Signature mode: verify the signature against the .ima keyring
    │
    ├── Check fails → DENY access (file content was tampered with)
    │
    └── Check passes → ALLOW access ✓
```

> If EVM is not enabled or not yet initialized, Step 1 is skipped and IMA proceeds directly to Step 2.


## Setting Up EVM

For step-by-step setup instructions, kernel configuration, EVM control values, and signing commands, see the [EVM Hands-On Lab](10_evm_hands_on_lab.md).

## References

- [`security/integrity/evm/`](https://github.com/torvalds/linux/tree/master/security/integrity/evm) — EVM kernel implementation
- [`ima-evm-utils`](https://github.com/linux-integrity/ima-evm-utils) — `evmctl` tool for signing and verification

---

[← Previous: IMA](04_ima.md) · [Next: Filesystem Integrity →](06_filesystem_integrity.md)
