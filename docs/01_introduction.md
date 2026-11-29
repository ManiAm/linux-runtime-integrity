# Linux Runtime Integrity

## What Is Runtime Integrity?

UEFI Secure Boot verifies the boot chain — firmware, bootloader, and kernel — before the operating system starts. But once the kernel is running, secure boot's job is done. It has no further role. From that point on, the kernel itself is responsible for maintaining the integrity of the system.

**Linux runtime integrity** refers to the set of kernel mechanisms that protect the system *after* boot: ensuring that only trusted code runs in the kernel, that the kernel's own state cannot be tampered with, and that files on disk have not been modified. These mechanisms extend the chain of trust from the firmware all the way into the running operating system and its applications.

Without runtime integrity, an attacker who gains root access after boot could load a malicious kernel module, overwrite kernel memory, replace system binaries, or tamper with security-critical files — and no boot-time verification would detect or prevent it.

## Topics Covered

This guide walks through each layer of Linux runtime integrity, from module verification to filesystem protection.

- **[Kernel Module Signing](02_kernel_module_signing.md)** — How loadable kernel modules (`.ko` files) are cryptographically signed at build time and verified at load time, so only trusted code runs at ring 0.

- **[Kernel Lockdown and kexec](03_kernel_lockdown_and_kexec.md)** — How the Lockdown LSM closes the remaining doors into the running kernel (`/dev/mem`, MSR writes, raw kexec, etc.) and how `kexec` can be secured with signature verification.

- **[IMA](04_ima.md)** — How IMA (Integrity Measurement Architecture) verifies files at access time — measurement, appraisal, audit, and policy hooks.
- **[EVM](05_evm.md)** — How EVM (Extended Verification Module) protects file metadata from offline tampering — HMAC mode, digital signature mode, and how EVM works with IMA.

- **[Filesystem Integrity](06_filesystem_integrity.md)** — Block-level protection with dm-verity, per-file integrity with fs-verity, and container image signing.

> For kernel image signing, see the [Secure Boot](https://github.com/ManiAm/secure-boot) project.

## The Complete Runtime Trust Chain

Putting it all together — here is every verification layer from power-on to a running application, showing which component verifies what and how:

```
Power on
    │
    ▼
Hardware Root of Trust (CPU fuses)
    │  Verifies: firmware
    │  Mechanism: OTP fuse hash + immutable verification agent
    │
    ▼
UEFI Secure Boot (firmware)
    │  Verifies: EFI boot target (bootloader, EFI-stub kernel, or UKI)
    │  Mechanism: PK → KEK → db/dbx
    │
    ▼
Boot Chain (shim → GRUB, GRUB alone, or direct EFI-stub/UKI)
    │  Verifies: kernel image (+ initramfs if UKI)
    │  Mechanism: Authenticode / GPG / Secure Boot chain
    │  Tools: sbsign, pesign, ukify, gpg
    │
    ▼
Kernel starts
    │
    ├── Kernel Module Signing
    │   Verifies: every .ko file loaded
    │   Trust anchor: X.509 cert embedded in kernel (.builtin_trusted_keys)
    │   Mechanism: CMS signature appended to .ko, verified at load time
    │
    ├── Lockdown LSM + kexec Signing
    │   Lockdown blocks: /dev/mem, raw kexec, unsigned modules, MSR writes, etc.
    │   kexec verifies: any kernel loaded via kexec_file_load()
    │   Trust anchor: kernel keyrings (.builtin, .secondary, .platform)
    │   Mechanism: PE/COFF (Authenticode) signature on kexec'd kernel image
    │
    ├── IMA Appraisal
    │   Verifies: executables, libraries, modules, firmware, scripts
    │   Trust anchor: signing keys in .ima keyring
    │   Mechanism: signature or hash in security.ima xattr
    │
    ├── EVM
    │   Verifies: integrity of security extended attributes
    │   Trust anchor: HMAC key (TPM-sealed) or EVM signing key
    │   Mechanism: HMAC or signature in security.evm xattr
    │
    ├── dm-verity
    │   Verifies: every block read from the root filesystem
    │   Trust anchor: root hash (from signed command line or initramfs)
    │   Mechanism: Merkle tree over all data blocks
    │
    ├── fs-verity
    │   Verifies: individual files on read-write filesystems
    │   Trust anchor: file digest (authenticated by IMA or userspace)
    │   Mechanism: per-file Merkle tree
    │
    └── Container Image Signing
        Verifies: container images before deployment
        Trust anchor: signing keys in admission controller policy
        Mechanism: Sigstore / Notary / policy-driven admission
```

## Threat-to-Layer Mapping

Each layer protects against a different threat. No single mechanism covers everything:

| Threat | Which Layer Addresses It |
|---|---|
| Firmware replaced on SPI flash | Hardware Root of Trust |
| Bootloader replaced on ESP | UEFI Secure Boot |
| Kernel replaced on disk | Kernel image signing (Authenticode / GPG) verified by bootloader or firmware |
| Initramfs modified on disk | UKI (bundled + signed); TPM PCR sealing; no standalone verification in mainline kernel |
| Malicious kernel module loaded | Kernel module signing + Lockdown |
| kexec into unsigned kernel | kexec signing + Lockdown |
| Root filesystem modified offline | dm-verity |
| Binary/library replaced at runtime | IMA Appraisal |
| Extended attributes tampered offline | EVM |
| Individual file modified on rw filesystem | fs-verity |
| Malicious container image deployed | Container image signing + admission control |

---

[Next: Kernel Module Signing →](02_kernel_module_signing.md)
