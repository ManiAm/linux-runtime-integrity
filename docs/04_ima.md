# IMA (Integrity Measurement Architecture)

## Verifying Files at Runtime

[Kernel module signing](02_kernel_module_signing.md) verifies kernel modules at load time, and [Lockdown](03_kernel_lockdown_and_kexec.md) restricts direct access to kernel internals. But what about everything else the system runs — executables, shared libraries, firmware blobs, configuration files? If an attacker replaces `/usr/bin/sshd` with a backdoored version on disk, nothing we have covered so far would detect or prevent it.

**IMA** (Integrity Measurement Architecture) fills this gap. IMA verifies file contents at the point of access.

## What IMA Does

IMA is a Linux kernel subsystem that checks the integrity of files when they are accessed. Every time the system runs a program, loads a shared library, or reads firmware, IMA can step in and ask: "has this file been tampered with?"

IMA does not constantly scan the filesystem in the background. It is **event-driven** — it only checks a file when something triggers an access (like executing a binary), and it caches the result so the same file is not re-checked unnecessarily.

IMA provides three capabilities:

| Capability      | What It Does                                                                              | Blocks Files? |
|-----------------|-------------------------------------------------------------------------------------------|---------------|
| **Measurement** | Records a hash of each accessed file in a log — "what ran on this system?"                | No |
| **Appraisal**   | Checks each file against stored metadata before allowing access — "is this file trusted?" | **Yes** |
| **Audit**       | Logs file hashes to the kernel audit subsystem — "what was accessed, for the record?"     | No |

These capabilities are independent — a system can use any combination of them. Each one is explained in the sections below.

<img src="../pics/01_ima_architecture_overview.png" alt="segment" width="900">

## IMA Measurement

Measurement is the most basic IMA capability — it **records** what files the system has accessed without blocking anything. Think of it as a security camera: it does not stop anyone, but it creates a log that can be reviewed later.

IMA only measures files that match its loaded **policy** — not every file on the system (see the [IMA Policy](#ima-policy) section). When a file matches a measurement rule, IMA:

1. Computes a cryptographic hash of the file's contents

2. Records an entry in the **IMA measurement log** — an ordered list maintained in kernel memory and exposed at `/sys/kernel/security/ima/ascii_runtime_measurements`. This log is volatile — it is lost on reboot.

3. If a [TPM](https://github.com/ManiAm/TPM) is present, extends a digest into a TPM Platform Configuration Register (PCR) to create a tamper-evident record

### Anatomy of a Log Entry

Each line in the measurement log has five fields. Here is a sample from a typical Ubuntu system after boot:

```
10 0adefe762c149c7cec19da62f0da1297fcfbffff ima-ng sha256:000000000000...0000 boot_aggregate
10 7f7e78b1700876982a2ea9e98dc0a557501e6b35 ima-ng sha256:3c4b78ddb68e...1e3 /usr/lib/systemd/systemd
10 f2186cb188d1996359851a601cb9d7ca3eeda392 ima-ng sha256:c0b20d6e1ced...b40 /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
```

Breaking down a single entry:

```
10  7f7e78b170087698...  ima-ng  sha256:3c4b78ddb68e...  /usr/lib/systemd/systemd
 1          2               3              4                        5
```

| # | Field                 | What It Is |
|---|-----------------------|---|
| 1 | **PCR index**         | The TPM register this measurement was extended into (default: 10) |
| 2 | **Template digest**   | Hash of the log entry — this value is extended into the TPM for remote attestation |
| 3 | **Template name**     | The format of the log entry — `ima-ng` is the default on modern kernels |
| 4 | **File content hash** | The hash of the file's actual contents, prefixed with the algorithm name |
| 5 | **Filename**          | The full path of the file that was measured |

The first entry is always `boot_aggregate` — a special record that captures the initial TPM PCR state at boot. Every subsequent entry represents a file that matched an IMA measurement policy rule.

The exact fields in each entry depend on the **measurement template**, which is configurable via kernel options or the `ima_template=` boot parameter. The default template `ima-ng` produces the five-field format shown above.

**What happens when a file is accessed multiple times?** IMA tracks each unique (file, hash) pair. If you run the same unmodified file ten times, only one entry appears in the log — IMA already recorded that version. However, if the file is modified and accessed again, IMA sees a different hash and adds a **new** entry alongside the original. Both versions remain in the log — IMA never removes or overwrites old entries. This append-only design ensures the log captures every version of every file the system has seen.

### Why Extend into the TPM?

The measurement log in kernel memory can be read — and potentially tampered with — by a privileged process. The TPM provides a hardware-backed guarantee of integrity.

IMA does not extend the raw file hash into the TPM. Instead, it extends a **measurement template digest** — a composite value that includes the file hash along with event metadata (such as the filename and hash algorithm). The default TPM register is PCR 10, but policies can select other PCRs using the `pcr=` directive.

PCR extension is a one-way cryptographic operation: each new value is hashed together with the previous value, so the final PCR reflects the entire ordered sequence of measurements. A PCR cannot be reset or forged without detection.

This enables **[remote attestation](https://github.com/ManiAm/TPM/blob/master/docs/02-TPM-internals.md)**: a remote verifier requests the TPM's signed PCR values and compares them against the measurement log. If any file differs from what was expected, or if the log has been altered, the PCR values will not match.

<img src="../pics/02_ima_measurement_remote_attestation.png" alt="segment" width="900">

> **Note:** Measurement is passive — it does not prevent untrusted files from running. Its value lies in creating an auditable, tamper-evident record that can be verified after the fact, either locally or by a remote party.


## IMA Appraisal

IMA Appraisal is the capability that actually **blocks** unauthorized files. When a file is accessed, IMA checks it against integrity metadata stored as an extended attribute on the file. If the check fails, access is denied.

### Where Is the Metadata Stored?

Every file on a Linux filesystem has standard metadata — owner, permissions, timestamps. Filesystems also support **extended attributes** (xattrs): additional name–value pairs attached to any file. Think of them as sticky notes the kernel can read and write on each file.

Linux reserves the `security.*` namespace for security-related xattrs — only privileged processes can modify them. IMA stores its integrity metadata in the `security.ima` extended attribute.

> **Appraisal vs. Measurement:** These are independent mechanisms that use different data. Measurement records file hashes in a kernel-memory log (and extends them into the TPM). Appraisal reads pre-stored metadata from the file's `security.ima` extended attribute on disk. A system can use one, both, or neither — appraisal does not consult the measurement log, and measurement does not consult extended attributes.

### Two Forms of Integrity Metadata

The `security.ima` attribute can hold either a hash or a digital signature:

| Type | What Is Stored | What It Proves |
|---|---|---|
| **Hash** | A cryptographic hash of the file's contents | The file has not been modified since the hash was recorded |
| **Digital Signature** | A signature over the file's hash, created with a private key | The file has not been modified **and** was signed by someone who holds the private key |

The key difference is that a hash only proves integrity (the file is unchanged), while a signature proves both integrity and **authenticity** (the file came from a trusted source).

> **Important:** Hash-based appraisal has a weakness — if an attacker has offline access to the disk, they can modify the file, recompute the hash, and replace `security.ima`. IMA would not detect this because the new hash matches. Digital signatures solve this problem: the attacker would need the private key to forge a valid signature. [EVM](05_evm.md) provides another layer of protection by sealing the metadata itself.

### Inspecting the `security.ima` Attribute

You can inspect the `security.ima` attribute on any file with `getfattr`:

```bash
getfattr -n security.ima -e hex /usr/bin/bash
```

A **hash-based** attribute looks like this:

```
# file: usr/bin/bash
security.ima=0x04043efccc187bafa75ff1e37d246270ab3e7aa559f242c7a52bf3ec2a1b5450bdbd
```

The first byte (`0x04`) identifies this as a stored hash, and the second byte (`0x04`) indicates the hash algorithm (SHA-256). The remaining bytes are the hash digest. These attributes are compact — typically around 34 bytes for SHA-256.

A **signature-based** attribute is much longer (~264 bytes) — it contains a full cryptographic signature with metadata:

```
# file: usr/bin/my_signed_binary
security.ima=0x030204b40a...  (much longer)
```

The first byte (`0x03`) indicates a digital signature, and the second byte (`0x02`) specifies version 2 of the signature format.

| First bytes | Meaning |
|-------------|---------|
| `0x0404`    | Stored hash — type byte `0x04`, algorithm byte `0x04` (SHA-256) |
| `0x0302`    | Digital signature — type byte `0x03`, format version `0x02` |

If a file has no `security.ima` attribute, `getfattr` returns "No such attribute".

Modern IMA also supports **appended signatures** (`modsig`) for certain kernel-loaded files (when `CONFIG_IMA_APPRAISE_MODSIG` is enabled) and signatures based on **fs-verity digests**. These are beyond the scope of this introduction.

### How Appraisal Works

When a process tries to open or execute a file, IMA follows this decision flow:

```
Process attempts to open/execute a file
    │
    ▼
Does any IMA policy rule match this file?
    │
    ├── No  → allow (IMA does not interfere with this file)
    │
    └── Yes → read the security.ima extended attribute
              │
              ├── Attribute missing → deny access
              │
              └── Attribute present → verify it:
                  │
                  ├── Hash stored?
                  │   Recompute the file's hash and compare
                  │   ├── Match    → allow ✓
                  │   └── Mismatch → deny ✗
                  │
                  └── Signature stored?
                      Verify against the kernel's .ima keyring
                      ├── Valid   → allow ✓
                      └── Invalid → deny ✗
```

> **Note:** Passing IMA appraisal does not guarantee access on its own. Normal Linux permission checks and other security mechanisms (SELinux, AppArmor, etc.) still apply independently.

### IMA Appraisal Modes

IMA appraisal supports four modes, set via the `ima_appraise=` kernel command-line parameter (requires `CONFIG_IMA_APPRAISE_BOOTPARAM`):

| Mode      | What Happens | When to Use It |
|-----------|--------------|----------------|
| `off`     | Appraisal is completely disabled | Troubleshooting, or when IMA appraisal is not needed |
| `log`     | Files are checked, but failures are only logged — nothing is blocked | Testing a new policy before enforcing it |
| `fix`     | Missing or incorrect hash attributes are automatically recalculated and stored | Initial setup — populating `security.ima` for the first time |
| `enforce` | Files that fail appraisal are denied access | Production — the system is locked down |

When first deploying IMA appraisal, you do not start in full enforcement — that would immediately block every file that has not been set up yet. A typical progression is: start with `log` to identify what your policy covers, use `fix` to populate hashes, then switch to `enforce`.

> **Important:** `fix` mode only populates hash-based attributes. It cannot generate digital signatures — those require the private signing key and must be created using `evmctl` on a trusted signing system. Also, on architectures that report Secure Boot as enabled, the kernel may ignore attempts to weaken appraisal via this boot parameter.

### Signing Files for IMA

When your appraisal policy requires digital signatures (`appraise_type=imasig`), every covered file must carry a valid signature in its `security.ima` attribute before the system is switched to `enforce` mode.

IMA does not include its own signing tool — file signing is done with `evmctl`, a command-line utility from the [ima-evm-utils](https://github.com/linux-integrity/ima-evm-utils) package. It computes the file's hash, signs that hash with your private key, and stores the resulting signature in `security.ima`.

```bash
# Sign a single file
evmctl ima_sign --hashalgo sha256 \
    --key /path/to/private_key.pem /usr/bin/my_binary

# Sign all files under /usr
find /usr -type f -exec evmctl ima_sign --hashalgo sha256 \
    --key /path/to/private_key.pem {} \;
```

You can verify that the signature was written by inspecting the extended attribute:

```bash
getfattr -n security.ima -e hex /usr/bin/my_binary
```

For the kernel to verify these signatures at runtime, the corresponding **public** certificate must be loaded into the kernel's `.ima` keyring. This is typically done at boot — either via the initramfs or through a built-in key compiled into the kernel. The kernel's keyring trust restrictions apply, so having root privileges alone does not necessarily allow importing an arbitrary certificate.

<img src="../pics/03_ima_appraisal_signing_verification.png" alt="segment" width="900">

> **Note:** The private signing key should **never** reside on the target system being protected. Keep it on a separate signing machine or in an [HSM](https://github.com/ManiAm/HSM). If an attacker obtains the signing key, they can forge valid signatures for any file.

### Deployment Workflows

Deploying IMA appraisal means ensuring every covered file has valid `security.ima` metadata before switching to `enforce` mode. The approach depends on whether you use hashes or signatures:

**Hash-based deployment** — simpler to set up, but weaker against offline attacks:

1. Prepare a trusted system image
2. Boot with `ima_appraise=fix` — the kernel automatically computes and stores a hash in `security.ima` for each accessed file
3. Optionally protect metadata with [EVM](05_evm.md)
4. All subsequent boots with `ima_appraise=enforce`

**Signature-based deployment** — stronger security, but requires a signing infrastructure:

1. Build the trusted system image on a separate signing system
2. Sign all files covered by the appraisal policy using `evmctl ima_sign`
3. Load the trusted verification certificate into the kernel's `.ima` keyring
4. Boot with `ima_appraise=enforce` — `fix` mode is not needed since all files already carry valid signatures


## IMA Audit

Audit is the simplest IMA capability. When a file matches an audit rule in the IMA policy, IMA logs the file's hash to the kernel **audit subsystem** (`auditd`). The entries appear in the standard audit log — typically `/var/log/audit/audit.log`.

Unlike measurement, audit entries are not recorded in IMA's own measurement log and are not extended into the TPM. Unlike appraisal, audit never blocks access — it only logs. The table below summarizes how the three capabilities differ:

|                      | Measurement                   | Appraisal                          | Audit |
|----------------------|-------------------------------|------------------------------------|-------|
| **Blocks access?**   | No                            | Yes (in `enforce` mode)            | No    |
| **Where results go** | IMA measurement log + TPM PCR | Nowhere — acts as an inline gate (allow or deny) | Kernel audit log (`auditd`) |
| **Primary use**      | Remote attestation            | Runtime enforcement                | Compliance and forensics |

## IMA Policy

IMA does not check every file on the system — it only acts on files that match its **policy**. The policy is a single set of rules that governs all three capabilities (measurement, appraisal, and audit). Each rule specifies exactly one action — `measure`, `appraise`, or `audit` — along with conditions that determine which files it applies to. To measure *and* appraise the same file, you need two separate rules — one for each action. The policy is evaluated independently for each action type.

### Built-in Policies

The kernel ships with several pre-defined policies. These cover the most common use cases:

| Policy          | Action   | What It Covers |
|-----------------|----------|----------------|
| `tcb`           | Measure  | Executed binaries, loaded libraries, files opened by root, modules, and firmware |
| `critical_data` | Measure  | Security-critical kernel data (e.g., SELinux policy/state, device-mapper targets) |
| `appraise_tcb`  | Appraise | All files owned by root (excludes pseudo-filesystems like `/proc`, `/sys`) |
| `secure_boot`   | Appraise | Kernel modules, firmware, kexec images, and IMA policy files — all require digital signatures (`imasig`) |

These are activated via the `ima_policy=` boot parameter. You can combine multiple policies — they are concatenated:

```
GRUB_CMDLINE_LINUX="ima_policy=tcb ima_policy=appraise_tcb"
```

### Where Policies Come From

Beyond the built-in policies above, policies can be loaded from several other places depending on how the kernel is configured:

| Source                      | How It Works |
|-----------------------------|--------------|
| **Boot parameter**          | Pass `ima_policy=` on the kernel command line to select a built-in policy |
| **Architecture-specific**   | `CONFIG_IMA_ARCH_POLICY` activates platform rules based on the Secure Boot state |
| **Build-time requirements** | Config options like `CONFIG_IMA_APPRAISE_REQUIRE_MODULE_SIGS` hard-code appraisal rules |
| **Runtime custom policy**   | Write rules to `/sys/kernel/security/ima/policy` at boot or runtime (requires `CONFIG_IMA_WRITE_POLICY`) |

### How Rules Work

Each rule has three parts: an **action** (what to do), a **function hook** (when to do it), and optional **conditions** (which files to match). Here are some examples:

```
# Action:    measure
# Hook:      when a binary is executed
measure func=BPRM_CHECK

# Action:    audit
# Hook:      when a binary is executed
audit func=BPRM_CHECK

# Action:    appraise
# Hook:      when a binary is executed
# Condition: require a digital signature
appraise func=BPRM_CHECK appraise_type=imasig

# Appraise shared libraries loaded into executable memory
appraise func=MMAP_CHECK appraise_type=imasig

# Appraise kernel modules before they are loaded
appraise func=MODULE_CHECK appraise_type=imasig

# Appraise firmware blobs loaded by the kernel
appraise func=FIRMWARE_CHECK appraise_type=imasig

# Appraise kernel images loaded via kexec
appraise func=KEXEC_KERNEL_CHECK appraise_type=imasig
```

> **Caution:** These are illustrative rules, not a complete production policy. An overly broad appraisal policy could prevent a system from booting if required files are not signed.

### Function Hooks

Function hooks tell IMA *when* to check a file. Each hook corresponds to a specific kernel operation:

| Hook                 | What Triggers It |
|----------------------|------------------|
| `BPRM_CHECK`         | A program is executed (e.g., running `/usr/bin/sshd`) |
| `MMAP_CHECK`         | A file is loaded into executable memory (e.g., a shared library like `libc.so`) |
| `MODULE_CHECK`       | A kernel module (`.ko` file) is loaded |
| `FIRMWARE_CHECK`     | The kernel loads a firmware blob for a hardware device |
| `KEXEC_KERNEL_CHECK` | A kernel image is loaded via `kexec_file_load()` |
| `POLICY_CHECK`       | An IMA policy file itself is loaded |
| `FILE_CHECK`         | A file is opened — the most general hook, covers any file read |


## IMA and Lockdown

If [Secure Boot](https://github.com/ManiAm/secure-boot) verifies the boot chain, [Module Signing](02_kernel_module_signing.md) verifies kernel modules, and [Kernel Lockdown](03_kernel_lockdown_and_kexec.md) restricts kernel-level operations, why do we also need IMA? Because each mechanism protects a different scope:

| Mechanism           | What It Protects | When It Acts |
|---------------------|------------------|--------------|
| **Secure Boot**     | The boot chain — firmware, bootloader, kernel | At boot time only |
| **Module Signing**  | Kernel modules — rejects `.ko` files without a valid signature | At module-load time |
| **Kernel Lockdown** | The running kernel — blocks `/dev/mem`, raw kexec, MSR writes, etc. | At runtime, kernel-level operations |
| **IMA Appraisal**   | Files on disk — executables, libraries, firmware, scripts | At runtime, when files are accessed |

No single mechanism covers everything. Module Signing protects kernel modules and Lockdown shields the running kernel, but neither checks whether `/usr/bin/sshd` on disk has been replaced. IMA fills that gap.

### How They Connect

On some platforms, Secure Boot automatically activates IMA rules. When the kernel is built with `CONFIG_IMA_ARCH_POLICY`, detecting an active Secure Boot state causes the kernel to load architecture-specific IMA rules. You can also explicitly select the built-in `secure_boot` policy via `ima_policy=secure_boot`, which requires signatures for:

- Kernel modules (`MODULE_CHECK`)
- Firmware loaded by the kernel (`FIRMWARE_CHECK`)
- kexec'd kernel images (`KEXEC_KERNEL_CHECK`)
- IMA policy files (`POLICY_CHECK`)

Additional requirements can be hard-coded at build time (e.g., `CONFIG_IMA_APPRAISE_REQUIRE_MODULE_SIGS`) or loaded as a custom runtime policy.

> **Important:** Enabling Secure Boot or Lockdown alone does **not** guarantee that all executables, libraries, or firmware are subject to IMA appraisal. The actual coverage depends on the kernel build configuration, architecture, distribution patches, and loaded IMA policy. These mechanisms are complementary layers — each one is valuable, but they must be configured together for comprehensive protection.


## Checking Your System

For step-by-step commands to inspect IMA status, kernel configuration, measurement logs, and `security.ima` attributes on a live system, see the [IMA Hands-On Lab](09_ima_hands_on_lab.md).

## References

- [`security/integrity/ima/`](https://github.com/torvalds/linux/tree/master/security/integrity/ima) — IMA kernel implementation
- [`Documentation/security/IMA-templates.rst`](https://github.com/torvalds/linux/blob/master/Documentation/security/IMA-templates.rst) — IMA measurement template formats
- [`ima-evm-utils`](https://github.com/linux-integrity/ima-evm-utils) — `evmctl` tool for signing and verification
- [IMA Wiki](https://sourceforge.net/p/linux-ima/wiki/Home/) — IMA project wiki and documentation

---

[← Previous: Kernel Lockdown and kexec](03_kernel_lockdown_and_kexec.md) · [Next: EVM →](05_evm.md)
