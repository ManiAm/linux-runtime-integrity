# EVM Hands-On Lab

This lab walks through enabling and testing EVM (Extended Verification Module) on a Linux system. For the concepts behind EVM — what it protects, how the two modes work, and how it integrates with IMA — see [EVM](05_evm.md).

> **Prerequisites:**
> - A virtual machine (take a snapshot before starting — EVM changes are difficult to undo)
> - Completed the [IMA Hands-On Lab](09_ima_hands_on_lab.md), or at least have IMA appraisal working
> - Kernel built with EVM support (see [Check Kernel Configuration](#check-kernel-configuration) below)

---

## Part 1: Verifying EVM Support

### Check Kernel Configuration

```bash
grep -E "^CONFIG_EVM|^CONFIG_TRUSTED_KEYS|^CONFIG_ENCRYPTED_KEYS" /boot/config-$(uname -r)
```

The key options to look for:

| Option | What It Means |
|---|---|
| `CONFIG_EVM=y` | EVM is compiled into the kernel |
| `CONFIG_EVM_ATTR_FSUUID=y` | Filesystem UUID is included in HMAC calculation |
| `CONFIG_EVM_ADD_XATTRS=y` | Additional protected xattrs can be added at runtime |
| `CONFIG_EVM_LOAD_X509=y` | Load an X.509 certificate for EVM signature verification |
| `CONFIG_TRUSTED_KEYS=y` | TPM-sealed keys are supported (required for HMAC mode with TPM) |
| `CONFIG_ENCRYPTED_KEYS=y` | Encrypted keys are supported (required for HMAC mode) |

If `CONFIG_EVM` is not set to `y`, your kernel does not support EVM. You would need a kernel rebuild or a different distribution kernel.

### Check the EVM Interface

EVM exposes its control interface through `securityfs`, the same virtual filesystem used by IMA:

```bash
ls /sys/kernel/security/evm
```

You should see the `evm` file. This is where you enable EVM and select its mode.

---

## Part 2: EVM Control Values

The value you write to `/sys/kernel/security/evm` determines which modes are active:

| Value | What It Does |
|---|---|
| `1` | Enable HMAC validation and creation |
| `2` | Enable digital signature validation |
| `3` | Enable both HMAC and digital signature validation |
| `0x80000002` | Enable digital signature validation **and lock** — no further changes allowed |
| `0x80000003` | Enable both **and lock** — prevents any mode changes for the rest of the session |

The "lock" variants (`0x8000...`) are a one-way operation — once set, EVM settings cannot be changed until the next reboot. This prevents an attacker who gains root from disabling EVM.

---

## Part 3: Setting Up HMAC-Based EVM

HMAC mode uses a symmetric key to seal file metadata. The key is typically sealed to a [TPM](https://github.com/ManiAm/TPM) so it is only released after a trusted boot.

This assumes you have already provisioned a TPM-backed trusted master key and an encrypted EVM key (stored as blobs in `/etc/keys/`):

```bash
# 1. Load the trusted master key from the TPM-sealed blob
keyctl add trusted kmk "load $(cat /etc/keys/kmk)" @u

# 2. Load the encrypted EVM HMAC key (decrypted using the master key)
keyctl add encrypted evm-key \
    "load $(cat /etc/keys/evm-key)" @u

# 3. Tell the kernel to start EVM in HMAC mode
echo 1 > /sys/kernel/security/evm
```

After step 3, the kernel will verify existing `security.evm` HMACs on file access and automatically create new HMACs when protected attributes change.

---

## Part 4: Setting Up Digital Signature-Based EVM

Digital signature mode uses asymmetric cryptography. Signing happens on a **separate trusted machine** (never on the target system).

### On the Signing Machine

```bash
# 1. Create an IMA file signature (protects file content)
evmctl ima_sign --hashalgo sha256 \
    --key ima_private.pem /usr/bin/my_binary

# 2. Create an EVM portable signature (protects metadata)
evmctl sign --portable --hashalgo sha256 \
    --key evm_private.pem /usr/bin/my_binary
```

### On the Target System

Load the public certificates into the kernel's IMA and EVM keyrings, then enable EVM:

```bash
# Tell the kernel to start EVM in digital signature mode
echo 2 > /sys/kernel/security/evm
```

> **Key storage:** In HMAC mode, the EVM key is typically sealed to the [TPM](https://github.com/ManiAm/TPM) so it is only released after a trusted boot. In digital signature mode, the private key lives in an [HSM](https://github.com/ManiAm/HSM). See [Platform Integrity Keys](https://github.com/ManiAm/HSM/blob/master/docs/03_hsm_platform_integrity_keys.md) for details on both approaches.

---

## References

- [`security/integrity/evm/`](https://github.com/torvalds/linux/tree/master/security/integrity/evm) — EVM kernel implementation
- [`ima-evm-utils`](https://github.com/linux-integrity/ima-evm-utils) — `evmctl` tool for signing and verification
- [EVM Concepts](05_evm.md) — What EVM protects, HMAC vs. digital signature modes, portable signatures

---

[← Previous: IMA Hands-On Lab](09_ima_hands_on_lab.md)
