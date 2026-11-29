# IMA Hands-On Lab

A step-by-step guide to enabling and using IMA on Ubuntu LTS. You will enable measurement, explore the measurement log, set up appraisal to detect and block file tampering, and sign files for signature-based verification.

Each part builds on the previous one. Part 1 and Part 2 are **safe to run on any system** — measurement only observes, it never blocks. Parts 3 and 4 modify boot parameters and can prevent the system from booting if misconfigured — **use a virtual machine** for those.

> **Tested on:** Ubuntu 26.04 LTS (Resolute) with the stock `7.0.0-44-generic` kernel.

## Prerequisites

### Packages

Install the tools used throughout this lab:

```bash
sudo apt update
sudo apt install -y attr ima-evm-utils keyutils
```

| Package | What It Provides |
|---|---|
| `attr` | `getfattr` and `setfattr` — read and write extended attributes |
| `ima-evm-utils` | `evmctl` — sign files and manage IMA/EVM metadata |
| `keyutils` | `keyctl` — inspect and manage kernel keyrings |

### Disable Secure Boot (Recommended for This Lab)

If Secure Boot is active, Ubuntu automatically enables the Lockdown LSM and may load architecture-specific IMA rules. This adds complexity that can interfere with learning the basics. For this lab, **disable Secure Boot** in your VM's firmware settings so you have full control over which IMA policies are loaded.

You can check whether Secure Boot is currently active:

```bash
mokutil --sb-state
```

> **Note:** On systems without UEFI firmware (legacy BIOS), `mokutil` will report "EFI variables are not supported on this system." This is fine — it means Secure Boot is not in play and will not interfere with the lab.



## Part 1: Verifying IMA Support

Before enabling anything, confirm that your kernel was built with IMA support.

### Check the Kernel Configuration

```bash
grep -E "^CONFIG_IMA" /boot/config-$(uname -r)
```

You should see output similar to:

```
CONFIG_IMA=y
CONFIG_IMA_KEXEC=y
CONFIG_IMA_MEASURE_PCR_IDX=10
CONFIG_IMA_LSM_RULES=y
CONFIG_IMA_NG_TEMPLATE=y
CONFIG_IMA_DEFAULT_TEMPLATE="ima-ng"
CONFIG_IMA_DEFAULT_HASH_SHA256=y
CONFIG_IMA_DEFAULT_HASH="sha256"
CONFIG_IMA_APPRAISE=y
CONFIG_IMA_ARCH_POLICY=y
CONFIG_IMA_APPRAISE_BOOTPARAM=y
CONFIG_IMA_APPRAISE_MODSIG=y
CONFIG_IMA_MEASURE_ASYMMETRIC_KEYS=y
CONFIG_IMA_QUEUE_EARLY_BOOT_KEYS=y
CONFIG_IMA_SECURE_AND_OR_TRUSTED_BOOT=y
```

The key options to look for:

| Option | What It Means |
|---|---|
| `CONFIG_IMA=y` | IMA is compiled into the kernel |
| `CONFIG_IMA_APPRAISE=y` | IMA appraisal (file blocking) is available |
| `CONFIG_IMA_APPRAISE_BOOTPARAM=y` | The `ima_appraise=` boot parameter is available |
| `CONFIG_IMA_DEFAULT_HASH="sha256"` | SHA-256 is used for file hashes |
| `CONFIG_IMA_WRITE_POLICY=y` | Allow writing custom policy rules at runtime |
| `CONFIG_IMA_READ_POLICY=y` | Allow reading the currently loaded policy |
| `CONFIG_IMA_ARCH_POLICY=y` | Enable architecture-specific default policy (e.g., Secure Boot) |
| `CONFIG_IMA_APPRAISE_MODSIG=y` | Support appended signatures (modsig) on kernel-loaded files |

If `CONFIG_IMA` is not set to `y`, your kernel does not support IMA and the rest of this lab will not work. You would need a kernel rebuild or a different distribution kernel.

> **Note:** Ubuntu 26.04 does not set `CONFIG_IMA_WRITE_POLICY` or `CONFIG_IMA_READ_POLICY` by default. This means you cannot load custom IMA policy rules at runtime or read the currently loaded policy. This lab uses built-in policies (loaded via boot parameters) instead, which work regardless of these options.

There are also optional compile-time options that hard-code specific appraisal requirements (these are independent of the runtime policy):

| Option | What It Requires |
|---|---|
| `CONFIG_IMA_APPRAISE_REQUIRE_MODULE_SIGS` | Signed kernel modules |
| `CONFIG_IMA_APPRAISE_REQUIRE_FIRMWARE_SIGS` | Signed firmware |
| `CONFIG_IMA_APPRAISE_REQUIRE_KEXEC_SIGS` | Signed kexec images |
| `CONFIG_IMA_APPRAISE_REQUIRE_POLICY_SIGS` | Signed IMA policy files |

### Check That securityfs Is Mounted

IMA exposes its interfaces through `securityfs`, a virtual filesystem:

```bash
mount | grep securityfs
```

Expected output:

```
securityfs on /sys/kernel/security type securityfs (rw,nosuid,nodev,noexec,relatime)
```

If it is not mounted, mount it manually:

```bash
sudo mount -t securityfs securityfs /sys/kernel/security
```

### Check the IMA Runtime Directory

```bash
ls /sys/kernel/security/ima/
```

You should see files like:

```
ascii_runtime_measurements   binary_runtime_measurements   policy
ascii_runtime_measurements_sha1   binary_runtime_measurements_sha1
runtime_measurements_count   violations
```

These files are IMA's runtime interface. Even though IMA is compiled in, no policy may be loaded yet — which means IMA is not actively measuring or appraising anything. You can confirm:

```bash
sudo cat /sys/kernel/security/ima/runtime_measurements_count
```

> **Note:** Reading IMA runtime files requires root privileges. Use `sudo`.

If this returns `0` (or `1` with only a `boot_aggregate` entry), no files have been measured — IMA is idle because no policy rules are loaded. You can verify by looking at the measurement log:

```bash
sudo cat /sys/kernel/security/ima/ascii_runtime_measurements
```

The only entry should be the `boot_aggregate` — a special entry that records the initial state of the TPM PCRs at boot:

```
10 0adefe762c149c7cec19da62f0da1297fcfbffff ima-ng sha256:0000000000000000000000000000000000000000000000000000000000000000 boot_aggregate
```

That changes in Part 2.



## Part 2: IMA Measurement

Measurement records which files the system accesses. It never blocks anything — think of it as turning on IMA's "security camera." This part is safe to run on any system.

### Step 1: Enable the TCB Measurement Policy

The easiest way to start measuring is to use the built-in `tcb` (Trusted Computing Base) policy. This policy measures all executed programs, all loaded libraries, and all files opened by root.

Add it to the kernel command line by editing GRUB:

```bash
sudo nano /etc/default/grub
```

Find the `GRUB_CMDLINE_LINUX` line and add `ima_policy=tcb`:

```
GRUB_CMDLINE_LINUX="ima_policy=tcb"
```

If the line already has other parameters, append to them (space-separated inside the quotes).

Apply the change and reboot:

```bash
sudo update-grub
sudo reboot
```

### Step 2: Verify Measurement Is Active

After reboot, check how many files have been measured:

```bash
sudo cat /sys/kernel/security/ima/runtime_measurements_count
```

You should see a number in the hundreds or thousands — every program and library used during boot was measured. On a typical Ubuntu 26.04 system, expect around **2,000–3,000** entries after a fresh boot. Compare this to the `1` (just `boot_aggregate`) you saw in Part 1.

### Step 3: Explore the Measurement Log

The measurement log is a plain-text file with one entry per measured file:

```bash
sudo head -5 /sys/kernel/security/ima/ascii_runtime_measurements
```

You should see the `boot_aggregate` entry followed by system binaries and libraries measured during boot. See [Anatomy of a Log Entry](04_ima.md#anatomy-of-a-log-entry) for a detailed breakdown of each field.

### Step 4: Observe a New Measurement

Let's create a test script and watch it appear in the log.

First, note the current measurement count:

```bash
sudo cat /sys/kernel/security/ima/runtime_measurements_count
```

Create a test script:

```bash
cat > /tmp/ima_test.sh << 'EOF'
#!/bin/bash
echo "Hello from IMA lab"
EOF
chmod +x /tmp/ima_test.sh
```

Run it:

```bash
/tmp/ima_test.sh
```

Check the new count and look for your script in the log:

```bash
sudo cat /sys/kernel/security/ima/runtime_measurements_count
sudo grep "ima_test" /sys/kernel/security/ima/ascii_runtime_measurements
```

You should see the count increased by one, and an entry for `/tmp/ima_test.sh` with its hash:

```
10 a8cafc7266a53d69b5663b824d51df09e3ba789b ima-ng sha256:2d8ab393297490c5613c58598764c24b3542c3817f4e1b676c1ba5a278acd709 /tmp/ima_test.sh
```

IMA recorded the fact that this script was executed.

### Step 6: See That Measurement Does Not Block

Measurement is purely passive. Modify the script and run it again:

```bash
echo 'echo "I have been modified"' >> /tmp/ima_test.sh
/tmp/ima_test.sh
```

The modified script runs without any issue. If you check the log again, you will see a **second entry** for the same file — but now with a different hash:

```bash
sudo grep "ima_test" /sys/kernel/security/ima/ascii_runtime_measurements
```

```
10 a8cafc7266a53d69... ima-ng sha256:2d8ab39329749... /tmp/ima_test.sh
10 d0da5ad5cd4c46fd... ima-ng sha256:b43009928250e... /tmp/ima_test.sh
```

Both the original and modified versions were recorded — IMA keeps both entries and never overwrites old ones (see [Anatomy of a Log Entry](04_ima.md#anatomy-of-a-log-entry) for details). IMA did not block the modification — it only logged it. Blocking is the job of **appraisal**, which is covered next.

### What Can You Do with Measurements?

Measurement by itself does not block anything — its value lies in creating a **tamper-evident record** of every file the system executed or loaded. This record has two main uses:

- **Remote attestation** — When a TPM is present, IMA extends each measurement into a TPM PCR (Platform Configuration Register). A remote server can request the TPM's signed PCR values and compare them against the measurement log. If any file was modified or the log was tampered with, the values will not match. This lets a remote party verify exactly what software ran on the system. See [TPM and Remote Attestation](https://github.com/ManiAm/TPM) for details.

- **Local auditing and forensics** — Even without a TPM, the measurement log provides a chronological record of every binary, library, and script that was executed. After a security incident, this log helps determine what ran and whether any unexpected files were loaded.

Measurement answers the question *"what ran on this system?"* — but it cannot prevent untrusted files from running. That is the job of **appraisal**, covered next.

---

## Part 3: IMA Appraisal

Appraisal goes beyond recording — it checks files against stored integrity metadata and can **block access** if verification fails. This section modifies boot parameters and can make the system unbootable if misconfigured.

> **⚠️ Take a VM snapshot now before proceeding.** You will need it if something goes wrong.

### How Appraisal Differs from Measurement

Measurement asks: "what files were accessed?" — and writes the answer to a log.

Appraisal asks: "does this file match its expected integrity metadata?" — and blocks access if it does not. The integrity metadata is a hash or signature stored in the file's `security.ima` extended attribute. See [IMA Appraisal](04_ima.md#ima-appraisal) for the full explanation.

### Step 1: Boot in Fix Mode (Populate Hashes)

Before IMA can verify files, every file needs a `security.ima` attribute containing its hash. **Fix mode** does this automatically — the kernel computes and stores a hash for each file as it is accessed.

We will use the built-in `appraise_tcb` policy, which appraises all files owned by root (uid 0). This covers most system binaries, libraries, and configuration files.

Edit the GRUB configuration:

```bash
sudo nano /etc/default/grub
```

Set the kernel parameters:

```
GRUB_CMDLINE_LINUX="ima_policy=tcb ima_policy=appraise_tcb ima_appraise=fix"
```

> **What each parameter does:**
> - `ima_policy=tcb` — enables measurement (from Part 2)
> - `ima_policy=appraise_tcb` — enables appraisal for files owned by root
> - `ima_appraise=fix` — tells IMA to auto-populate missing hashes instead of blocking

Apply and reboot:

```bash
sudo update-grub
sudo reboot
```

### Step 2: Trigger Hash Population

In fix mode, IMA populates the `security.ima` attribute for each file as it is accessed. The boot process already accessed many files, but to ensure broad coverage, force a read of all root-owned files in key system directories:

```bash
# Access critical system binaries, libraries, and config files
sudo find /usr/bin /usr/sbin /usr/lib /etc -type f -uid 0 -exec head -c 1 {} \; 2>/dev/null >/dev/null
```

This takes a few minutes — it reads the first byte of every root-owned file, which triggers IMA to compute and store each file's hash. Thorough coverage here reduces the chance of boot failures when switching to enforce mode later.

### Step 3: Inspect the Populated Hashes

Now check that `security.ima` attributes were created:

```bash
getfattr -n security.ima -e hex /usr/bin/bash
```

Expected output:

```
# file: usr/bin/bash
security.ima=0x04043efccc187bafa75ff1e37d246270ab3e7aa559f242c7a52bf3ec2a1b5450bdbd
```

The `0x0404` prefix means this is a SHA-256 hash. See [Two Forms of Integrity Metadata](04_ima.md#two-forms-of-integrity-metadata) for the full byte-format breakdown.

You can confirm the hash matches the actual file contents:

```bash
# The xattr hash (strip the 0x0404 prefix)
getfattr -n security.ima -e hex /usr/bin/bash 2>&1 | grep security.ima

# The actual file hash
sha256sum /usr/bin/bash
```

The hex digits after `0x0404` in the xattr should match the `sha256sum` output.

If a file shows "No such attribute", it was not accessed during fix mode and has no hash yet. You can trigger population by reading the file (e.g., `head -c 1 /path/to/file`), and IMA will populate the hash automatically while still in fix mode.

### Step 4: Boot in Enforce Mode

> **⚠️ Take another VM snapshot before this step.** Enforce mode denies access to any file that fails appraisal. If essential system files are missing their `security.ima` attribute (because they were never accessed during fix mode), the system may fail to boot.

Skip log mode and go directly to enforce — the results are clearer and more instructive.

Edit GRUB:

```bash
sudo nano /etc/default/grub
```

```
GRUB_CMDLINE_LINUX="ima_policy=tcb ima_policy=appraise_tcb ima_appraise=enforce"
```

```bash
sudo update-grub
sudo reboot
```

> **If the system fails to boot:** Restore your VM snapshot, boot back into fix mode, run the `find` command from Step 2 again to populate more hashes, and retry.

### Step 5: Test That Tampering Is Blocked

After the system boots in enforce mode, create a test binary and verify that IMA blocks tampered files.

First, compile a simple test program:

```bash
cat > /tmp/ima_test.c << 'EOF'
#include <stdio.h>
int main(int argc, char *argv[]) {
    printf("IMA test: %s\n", argc > 1 ? argv[1] : "no argument");
    return 0;
}
EOF
gcc -o /tmp/ima_test_bin /tmp/ima_test.c
sudo cp /tmp/ima_test_bin /usr/local/bin/ima_test_bin
sudo chown root:root /usr/local/bin/ima_test_bin
```

This binary is brand new — it has no `security.ima` attribute yet. In enforce mode, IMA would block it immediately. We need to manually compute its hash and store it as an xattr (in fix mode, IMA does this automatically on first access, but enforce mode only checks — it never populates):

```bash
sudo evmctl ima_hash /usr/local/bin/ima_test_bin

# Execute — should work
/usr/local/bin/ima_test_bin "before tampering"
```

Expected output:

```
IMA test: before tampering
```

Now simulate an attack — set a **deliberately wrong hash** (as an attacker with offline disk access might do):

```bash
# Replace the hash with a fake one
sudo setfattr -n security.ima \
    -v "0x0404aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" \
    /usr/local/bin/ima_test_bin

# Force the kernel to drop cached results
sudo bash -c 'echo 3 > /proc/sys/vm/drop_caches'

# Try to execute — should be BLOCKED
/usr/local/bin/ima_test_bin "after tampering"
```

Expected output:

```
bash: /usr/local/bin/ima_test_bin: Permission denied
```

IMA blocked the execution because the stored hash does not match the file's actual contents. Check the kernel audit log for confirmation:

```bash
sudo dmesg | tail -5
```

```
audit: type=1800 ... op=appraise_data cause=invalid-hash comm="bash" name="/usr/local/bin/ima_test_bin" ...
```

You can also test with a completely **missing** hash:

```bash
# Remove the security.ima attribute entirely
sudo setfattr -x security.ima /usr/local/bin/ima_test_bin
sudo bash -c 'echo 3 > /proc/sys/vm/drop_caches'

# Try to execute — should also be BLOCKED
/usr/local/bin/ima_test_bin "no hash"
```

```
bash: /usr/local/bin/ima_test_bin: Permission denied
```

Both `invalid-hash` and `missing-hash` result in `Permission denied` in enforce mode.

### Appraisal Summary

| Mode      | What Happens                                                    | Use For |
|-----------|-----------------------------------------------------------------|---------|
| `fix`     | Missing hashes are auto-populated, no access is denied          | Initial setup |
| `log`     | Integrity failures are logged (via audit) but access is allowed | Testing and debugging |
| `enforce` | Integrity failures deny access                                  | Production lockdown |

The recommended progression: **fix → log → enforce**. Always verify with `log` before switching to `enforce`.

> **Important detail:** In `fix` and `log` modes, the kernel automatically recalculates and stores updated hashes when a privileged process modifies a file. This means these modes cannot detect tampering by root on a running system — the hash silently gets updated to match the new content. **Enforce mode** does not auto-update: if a file is modified, the old hash remains and future access is denied. The primary threat model for hash-based appraisal is **offline attacks** (e.g., booting from a USB drive and modifying files on disk), where there is no running kernel to auto-update hashes.



## Part 4: Signing Files for IMA Appraisal

Hash-based appraisal (Part 3) has a weakness: an attacker with offline disk access can modify a file *and* replace its hash. **Signature-based appraisal** solves this — the attacker would need the private signing key to forge a valid signature.

### Step 1: Generate a Signing Key Pair

Create an RSA private key and a self-signed X.509 certificate:

```bash
# Create a directory for the lab keys
mkdir -p ~/ima-lab-keys && cd ~/ima-lab-keys

# Generate a 2048-bit RSA private key
openssl genrsa -out ima_signing_key.pem 2048

# Create a self-signed X.509 certificate (valid for 1 year)
openssl req -new -x509 -sha256 \
    -key ima_signing_key.pem \
    -out ima_signing_cert.pem \
    -days 365 \
    -subj "/CN=IMA Lab Signing Key"
```

You now have:
- `ima_signing_key.pem` — the **private key** (used to sign files, must be protected)
- `ima_signing_cert.pem` — the **public certificate** (loaded into the kernel for verification)

### Step 2: Sign a File

```bash
# Create a test file
cat > /tmp/ima_signed_test.sh << 'EOF'
#!/bin/bash
echo "Signed binary"
EOF
chmod +x /tmp/ima_signed_test.sh

# Sign it — this writes a digital signature into security.ima
sudo evmctl ima_sign --hashalgo sha256 \
    --key ~/ima-lab-keys/ima_signing_key.pem \
    /tmp/ima_signed_test.sh
```

You should see output confirming the signature was created:

```
hash(sha256): dd261b5dc945be79ab2c56dc830fbaa8a6e8c71e25d640c45fbe117965357f36
evm/ima signature: 264 bytes
```

### Step 3: Inspect the Signature

Compare the `security.ima` attribute of a hash-based file versus a signed file:

```bash
# A file with a hash (from fix mode)
echo "--- Hash-based (bash) ---"
getfattr -n security.ima -e hex /usr/bin/bash 2>/dev/null | grep security.ima

# The file we just signed
echo "--- Signature-based (test script) ---"
getfattr -n security.ima -e hex /tmp/ima_signed_test.sh 2>/dev/null | grep security.ima
```

Notice the difference:
- **Hash** attributes are short (~36 bytes) — they contain only a hash prefixed with type and algorithm bytes
- **Signature** attributes are much longer (~264 bytes) — they contain a full RSA signature with metadata

### Step 4: Verify and Tamper

The `evmctl ima_verify` command lets you verify a signature from the command line. It expects the certificate in **DER format** (not PEM), so convert it first:

```bash
# Convert PEM certificate to DER format
openssl x509 -in ~/ima-lab-keys/ima_signing_cert.pem \
    -out ~/ima-lab-keys/ima_signing_cert.der -outform DER

# Verify the signature — should succeed
evmctl ima_verify --key ~/ima-lab-keys/ima_signing_cert.der /tmp/ima_signed_test.sh
```

Expected output:

```
/tmp/ima_signed_test.sh: verification is OK
```

Now tamper with the file and verify again:

```bash
echo "# tampered" >> /tmp/ima_signed_test.sh
evmctl ima_verify --key ~/ima-lab-keys/ima_signing_cert.der /tmp/ima_signed_test.sh
```

Expected output:

```
/tmp/ima_signed_test.sh: verification failed: 0 (bad signature)
```

The verification fails because the file contents no longer match the signature. Unlike a hash, the attacker cannot re-sign the file without the private key.

### Kernel Verification (Beyond This Lab)

For the kernel to verify IMA signatures at runtime (not just `evmctl` on the command line), the public certificate must be loaded into the kernel's `.ima` keyring. This can be done by:

1. **Compiling the certificate into the kernel** — set `CONFIG_SYSTEM_TRUSTED_KEYS` to include your certificate, then rebuild the kernel
2. **Enrolling via Machine Owner Key (MOK)** — use `mokutil` to enroll the certificate through the UEFI MOK workflow (requires UEFI firmware)
3. **Loading at boot via initramfs** — the initramfs can call `keyctl` to load the certificate before the main system starts

Each approach has different security trade-offs. See [Signing Files for IMA](04_ima.md#signing-files-for-ima) for details.



## Cleanup

To return your system to its default state (no IMA measurement or appraisal):

```bash
# 1. Remove IMA boot parameters
sudo nano /etc/default/grub
# Change GRUB_CMDLINE_LINUX back to "" (empty) or its original value

# 2. Apply the change
sudo update-grub

# 3. Remove test files
sudo rm -f /usr/local/bin/ima_test_bin /tmp/ima_test.sh /tmp/ima_test.c
sudo rm -f /tmp/ima_test_bin /tmp/ima_signed_test.sh

# 4. Remove lab keys
rm -rf ~/ima-lab-keys

# 5. Reboot
sudo reboot
```

After reboot, IMA will still be compiled into the kernel but will be idle — no policy is loaded, so no files are measured or appraised.

> **Note:** The `security.ima` attributes that were written to system files during fix mode will remain on disk. They are harmless when no appraisal policy is active — IMA simply ignores them.



## What's Next

This lab covered IMA measurement and appraisal. To go further:

- **EVM** — Protect the `security.ima` attribute itself (and other security metadata) from offline tampering. See [EVM](05_evm.md).
- **Remote Attestation** — Use the TPM to prove to a remote server that the measurement log is authentic. See [TPM and Remote Attestation](https://github.com/ManiAm/TPM).
- **Filesystem Integrity** — Block-level protection with dm-verity and per-file integrity with fs-verity. See [Filesystem Integrity](06_filesystem_integrity.md).

---

[← Previous: Module Signing Build Lab](08_module_signing_build_lab.md) · [Next: EVM Hands-On Lab →](10_evm_hands_on_lab.md)
