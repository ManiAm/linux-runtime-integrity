# Linux Runtime Integrity

How the Linux kernel maintains a chain of trust at runtime — everything that happens **after** the boot chain hands control to the kernel: module signing, lockdown, kexec verification, IMA, EVM, and filesystem integrity.

## Concepts

| # | Topic | Description |
|----|-------|-------------|
| 01 | [Introduction](docs/01_introduction.md) | What Linux runtime integrity means, the complete trust chain from power-on to running applications, and threat-to-layer mapping |
| 02 | [Kernel Module Signing](docs/02_kernel_module_signing.md) | Build-time module signing with CMS/PKCS#7, enforcement modes, kernel configuration, key management strategies, and distro defaults |
| 03 | [Kernel Lockdown and kexec](docs/03_kernel_lockdown_and_kexec.md) | Lockdown LSM (integrity and confidentiality modes), Secure Boot integration, kexec system calls, and securing kexec with signature verification |
| 04 | [IMA](docs/04_ima.md) | IMA measurement, appraisal, and audit; policy hooks and function hooks; appraisal modes and deployment workflows |
| 05 | [EVM](docs/05_evm.md) | EVM HMAC and digital signature modes; portable vs. regular signatures; how EVM works with IMA |
| 06 | [Filesystem Integrity](docs/06_filesystem_integrity.md) | dm-verity block-level verification, fs-verity per-file integrity, container image signing, and IPE |

## Hands-On Labs

| # | Topic | Description |
|----|-------|-------------|
| 07 | [Inspecting Kernel Module Signing](docs/07_module_signing_inspection_lab.md) | Inspect the kernel's signing configuration, trusted keyrings, and signatures on distribution modules — no packages needed |
| 08 | [Module Signing Build Lab](docs/08_module_signing_build_lab.md) | Build a kernel module, load it unsigned, sign it with a custom key, and test signature enforcement |
| 09 | [IMA Hands-On Lab](docs/09_ima_hands_on_lab.md) | Enable IMA measurement and appraisal on Ubuntu LTS, explore the measurement log, detect and block file tampering, sign files with evmctl |
| 10 | [EVM Hands-On Lab](docs/10_evm_hands_on_lab.md) | Enable EVM, set up HMAC and digital signature modes, kernel configuration, and EVM control values |
