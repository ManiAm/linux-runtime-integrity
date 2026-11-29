# Module Signing Build Lab

A step-by-step guide to building a kernel module, loading it unsigned, signing it with a custom key, and testing signature enforcement. This lab continues from [Inspecting Kernel Module Signing](07_module_signing_inspection_lab.md), where you explored the kernel's signing configuration and trusted keyrings.

> **Tested on:** Ubuntu 26.04 LTS (Resolute) with the stock `7.0.0-44-generic` kernel.


## Install Kernel Headers and Build Tools

Distributions ship a pre-compiled kernel binary and pre-compiled modules — the full kernel source tree is not included. Most users never need to compile kernel code, so these tools are left out to save disk space.

To compile a module that is compatible with your running kernel, you need the **kernel headers** — a subset of the kernel source tree that contains the header files (`.h`), Makefiles, build scripts, and configuration for your specific kernel version. On Ubuntu, these are provided by the `linux-headers-$(uname -r)` package. This package also includes the `scripts/sign-file` tool, which is what the kernel build system uses to sign modules.

> **What does `$(uname -r)` mean?** It is a shell substitution that expands to your current kernel version (e.g., `7.0.0-44-generic`). This ensures you install headers that match the exact kernel you are running.

Kernel modules are written in C. To compile them you need a C compiler (`gcc`) and a build automation tool (`make`). On Ubuntu, the `build-essential` package provides both.

```bash
sudo apt update
sudo apt install -y build-essential linux-headers-$(uname -r)
```

| Package                     | What It Provides |
|-----------------------------|------------------|
| `linux-headers-$(uname -r)` | Kernel headers, Makefiles, and the `scripts/sign-file` signing tool — matched to your running kernel |
| `build-essential`           | `gcc` (C compiler), `make` (build automation), and related tools |



## Part 1: Building and Loading an Unsigned Module

### Write a Simple Kernel Module

Create a working directory:

```bash
mkdir -p ~/modsign-lab && cd ~/modsign-lab
```

Create the module source file — a minimal "hello world" that prints a message when loaded and unloaded:

```bash
cat > hello_modsign.c << 'EOF'
#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Lab");
MODULE_DESCRIPTION("Module signing lab");

static int __init hello_init(void)
{
    pr_info("hello_modsign: module loaded\n");
    return 0;
}

static void __exit hello_exit(void)
{
    pr_info("hello_modsign: module unloaded\n");
}

module_init(hello_init);
module_exit(hello_exit);
EOF
```

Create the Makefile — this tells the kernel build system how to compile the module:

```bash
cat > Makefile << 'EOF'
obj-m += hello_modsign.o

KDIR := /lib/modules/$(shell uname -r)/build

all:
	make -C $(KDIR) M=$(PWD) modules

clean:
	make -C $(KDIR) M=$(PWD) clean
EOF
```

> **How does this Makefile work?** It delegates to the kernel's own build system (at `/lib/modules/.../build`, which points to the installed kernel headers). The kernel build system knows how to compile `.c` files into loadable `.ko` modules with the correct flags and linking.

### Build the Module

```bash
make
```

```
make -C /lib/modules/7.0.0-44-generic/build M=/home/maniam/modsign-lab modules
...
  LD [M]  hello_modsign.ko
```

You now have a `hello_modsign.ko` file — a compiled kernel module.

### Verify It Is Unsigned

```bash
modinfo hello_modsign.ko | grep -E "name:|description|signer|sig_key|sig_hashalgo"
```

```
name:           hello_modsign
description:    Module signing lab
```

No `signer`, `sig_key`, or `sig_hashalgo` fields — the module has no signature.

### Load the Unsigned Module

Record the taint state before loading:

```bash
cat /proc/sys/kernel/tainted
```

```
0
```

Load the module:

```bash
sudo insmod hello_modsign.ko
```

The module loads successfully. Check that it is running:

```bash
lsmod | grep hello_modsign
```

```
hello_modsign          12288  0
```

Check the kernel log:

```bash
sudo dmesg | tail -3
```

```
hello_modsign: loading out-of-tree module taints kernel.
hello_modsign: module verification failed: signature and/or required key missing - tainting kernel
hello_modsign: module loaded
```

Two important messages:
1. **"module verification failed: signature and/or required key missing"** — the kernel noticed the module has no valid signature
2. **"tainting kernel"** — the kernel set a taint flag to record that unverified code is now running

Check the taint value:

```bash
cat /proc/sys/kernel/tainted
```

```
12288
```

The value changed from `0` to `12288`. This taint is **permanent** for the lifetime of this boot — it cannot be cleared without a reboot.

> **What does the taint value mean?** The taint value is a bitmask. `12288` = `4096 + 8192` = bit 12 (unsigned module) + bit 13 (out-of-tree module). See [Tainted kernels](https://docs.kernel.org/admin-guide/tainted-kernels.html) for all flags.

Unload the module when done:

```bash
sudo rmmod hello_modsign
```



## Part 2: Signing the Module

### Generate a Signing Key Pair

Create an RSA private key and a self-signed X.509 certificate. The certificate must be in **DER format** (a binary encoding) — this is what the kernel's `sign-file` tool expects:

```bash
cd ~/modsign-lab

openssl req -new -x509 -newkey rsa:2048 \
    -keyout mod_signing_key.pem \
    -outform DER -out mod_signing_cert.der \
    -nodes -days 365 \
    -subj "/CN=Module Signing Lab Key"
```

You now have:
- `mod_signing_key.pem` — the private key (PEM format)
- `mod_signing_cert.der` — the public certificate (DER format)

### Sign the Module

The `sign-file` tool is provided by the kernel headers package we installed earlier. It lives inside the headers directory:

```bash
/usr/src/linux-headers-$(uname -r)/scripts/sign-file \
    sha512 \
    mod_signing_key.pem \
    mod_signing_cert.der \
    hello_modsign.ko
```

> **Arguments:** `sha512` is the hash algorithm (matching the kernel's `CONFIG_MODULE_SIG_HASH`), followed by the private key, the public certificate, and the module file. The tool modifies the `.ko` file in place, appending the signature to the end of the file.

### Verify the Signature Was Added

```bash
modinfo hello_modsign.ko | grep -E "name:|signer|sig_key|sig_hashalgo"
```

```
name:           hello_modsign
signer:         Module Signing Lab Key
sig_key:        7F:0D:07:BE:A5:D6:83:96:AC:44:17:D2:57:08:F9:3E:CB:4B:C7:3E
sig_hashalgo:   sha512
```

The module now carries a signature. The `signer` field shows the CN from our certificate ("Module Signing Lab Key"), and `sig_hashalgo` confirms SHA-512.

### Load the Signed Module

```bash
sudo insmod hello_modsign.ko
```

The module loads. But check the kernel log:

```bash
sudo dmesg | tail -3
```

```
hello_modsign: module loaded
```

Our signing key is **not in the kernel's trusted keyrings** (we inspected those keyrings in the [previous lab](07_module_signing_inspection_lab.md#part-2-what-keys-does-the-kernel-trust) — our lab key is not among them). The kernel sees a valid signature structure, but it cannot verify it against any trusted key. In permissive mode, it loads the module anyway.

> **Why no taint message this time?** The kernel was already tainted from loading the unsigned module in Part 1 — taint flags are permanent for the boot session. Since the flags haven't changed, the kernel does not repeat the message.

Unload when done:

```bash
sudo rmmod hello_modsign
```



## Part 3: Testing Signature Enforcement

In permissive mode, any module loads (signed or not). **Enforcement mode** rejects modules unless they have a valid signature from a trusted key. Let's enable it and see the difference.

### Enable Enforcement at Runtime

```bash
# Check current state
cat /sys/module/module/parameters/sig_enforce
```

```
N
```

```bash
# Enable enforcement (one-way — cannot be turned off until reboot)
sudo bash -c 'echo 1 > /sys/module/module/parameters/sig_enforce'
cat /sys/module/module/parameters/sig_enforce
```

```
Y
```

> **Important:** This is a **one-way switch**. Once set to `Y`, it cannot be reset to `N` — not even by root. It stays enforced until the next reboot. This prevents an attacker who gains root from disabling enforcement.

### Try Loading the Lab Module (Untrusted Key)

Our module is signed, but the signing key is not in the kernel's trusted keyrings:

```bash
sudo insmod hello_modsign.ko
```

```
insmod: ERROR: could not insert module hello_modsign.ko: Key was rejected by service
```

The kernel rejected the module because the signing certificate is not trusted.

Check the kernel log:

```bash
sudo dmesg | tail -1
```

```
Loading of module with unavailable key is rejected
```

### Load a Distribution-Signed Module (Trusted Key)

Distribution modules are signed by Canonical's key, which is in the kernel's `.builtin_trusted_keys` keyring:

```bash
sudo modprobe btrfs
lsmod | grep btrfs
```

```
btrfs                2322432  0
```

The distribution-signed module loads without issue — its signing key is trusted.

```bash
sudo modprobe -r btrfs
```


## Cleanup

```bash
# Remove the lab directory
rm -rf ~/modsign-lab

# Reboot to clear the taint flags and reset sig_enforce back to N
sudo reboot
```

After reboot, `sig_enforce` returns to `N` and the kernel taint flags are cleared.

---

[← Previous: Inspecting Kernel Module Signing](07_module_signing_inspection_lab.md) · [Next: IMA Hands-On Lab →](09_ima_hands_on_lab.md)
