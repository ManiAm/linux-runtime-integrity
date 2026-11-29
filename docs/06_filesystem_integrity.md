# Filesystem Integrity

So far, [IMA](04_ima.md) and [EVM](05_evm.md) have provided file-level integrity mechanisms. IMA measurement logs cryptographic hashes of policy-selected files; IMA appraisal verifies file contents and can deny access when enforcement is enabled; and EVM protects selected security-sensitive file metadata. However, per-file checking is not always the best fit. Consider three common scenarios:

- **A phone or IoT device** ships with a complete operating-system image that should never change. Checking thousands of files individually would be slow and complex — it makes more sense to protect the entire OS filesystem at the **block-device level**, verifying blocks transparently as they are read.

- **An application server** deploys individual packages or binaries onto a writable filesystem. The entire filesystem cannot be made read-only, but specific deployed files need content protection with efficient on-demand verification.

- **A server running containers** downloads pre-built application images from the internet at runtime. These images do not exist on disk at boot time, so boot-time protections cannot automatically authenticate them.

Each scenario calls for a different approach. This section covers three complementary mechanisms that address them:

| Mechanism                                      | What It Does |
|------------------------------------------------|---|
| [dm-verity](#dm-verity--block-level-integrity) | Verifies every block on a read-only device using a Merkle hash tree — protects entire OS images |
| [fs-verity](#fs-verity--per-file-integrity) | Verifies individual files on a read-write filesystem using per-file Merkle trees — protects specific deployed files |
| [Container image signing](#container-image-signing) | Authenticates container images and their publishers before deployment — protects containerized workloads |

This section also covers [Integrity Policy Enforcement (IPE)](#integrity-policy-enforcement-ipe), a Linux Security Module that ties dm-verity and fs-verity into kernel access-control decisions.


## dm-verity — Block-Level Integrity

[dm-verity](https://docs.kernel.org/admin-guide/device-mapper/verity.html) (**dm** = device-mapper) is a Linux device-mapper target that provides transparent integrity verification for an entire **read-only** block device — if any block has been modified, the kernel detects it the moment that block is read. It is the technology behind verified root filesystems in Android, ChromeOS, and many IoT and container platforms.

<img src="../pics/dm-verify.png" alt="dm-verity architecture overview" width="500">

The diagram shows the runtime flow from top to bottom: an **Application** reads a file through a **read-only Filesystem**. The block read passes through the **dm-verity** layer in the kernel's device mapper, which checks the requested block from the **Data Device** against precomputed hashes on the **Hash Device** and a **Trusted Root Hash**. If the block is authentic, the data is returned; if not, the read is rejected. The sections below explain how this verification works in detail.

### How It Works

During image preparation, a userspace utility such as `veritysetup format` builds a **Merkle hash tree** over every block of the device.

#### What Is a Merkle Hash Tree?

A Merkle hash tree (named after [Ralph Merkle](https://en.wikipedia.org/wiki/Ralph_Merkle), who patented the concept in 1979) is a data structure designed to verify large amounts of data efficiently. Here is how it is constructed:

1. **Split the data into blocks.** The device is divided into fixed-size blocks (typically 4 KiB each).

2. **Hash each block.** Each block is hashed individually (e.g., with SHA-256). These hashes form the **leaf nodes** — the bottom layer of the tree.

3. **Pair and hash upward.** Adjacent leaf hashes are concatenated and hashed together to produce a **parent node**. Those parents are then paired and hashed again to produce grandparents, and so on.

4. **Arrive at a single root hash.** The process continues until only one hash remains at the top — the **root hash**. This single value represents the entire device.

<img src="../pics/merkle.png" alt="Merkle hash tree" width="600">

#### Why a Tree Instead of One Big Hash?

Hashing the entire device as a single blob would work for detection — any change would alter the hash — but **verification** would require reading and re-hashing the entire device every time. On a 4 GiB partition, that means reading all 4 GiB just to check one block. A Merkle tree solves this with a key property:

> To verify a single block, you only need the hashes along the path from that block's leaf up to the root — not the entire tree.

In this context, "verify" means checking whether a specific block is still exactly the same as when the tree was built — or whether it has been changed. The kernel re-hashes the requested block and walks up the tree, combining it with stored sibling hashes at each level, until it can check whether the result matches the trusted root hash.

<img src="../pics/merkle-verification.png" alt="Merkle tree verification" width="700">

The diagram above shows what happens when the kernel needs to verify **Data Block D0** (highlighted in orange). Follow the purple/blue path upward:

1. The kernel re-hashes block **D0** to produce **Leaf Hash H0**.
2. It retrieves the stored sibling hash **H1** (blue) and combines H0 + H1 to compute **Hash Node H01**.
3. It retrieves the next sibling, **Hash Node H23** (blue), and combines H01 + H23 to compute a candidate root hash.
4. It compares the result against the **Trusted Root Hash** (green). If they match, block D0 is authentic. If not, it has been tampered with.

Notice the gray nodes — blocks D1, D2, D3 and their individual leaf hashes H2 and H3 were **never read or re-hashed**. Only three stored hashes (H1, H23, and the root) were needed to verify one block. This is the efficiency of a Merkle tree.

In a binary Merkle tree, this walk from leaf to root is **log₂(N)** hashes long (where *N* is the total number of blocks):

| Device size | Data blocks | Binary tree depth |
|-------------|-------------|-------------------|
| 1 GiB       | 262,144     | ~18               |
| 4 GiB       | 1,048,576   | ~20               |
| 16 GiB      | 4,194,304   | ~22               |

#### dm-verity's Block-Based Hash Tree

The binary tree illustrated above is a simplified conceptual model. Linux dm-verity uses a **block-based** Merkle tree with a much higher fan-out, resulting in a shallower tree.

Rather than pairing two hashes at a time, dm-verity packs as many hash digests as will fit into a single **hash block** (typically the same size as a data block — 4 KiB). With SHA-256 (32-byte digests) and 4 KiB hash blocks, each hash block holds:

> 4096 ÷ 32 = **128 digests**

This means each parent hash block covers 128 children instead of 2. Additionally, dm-verity **salts** each hash — in the current on-disk format (version 1), a configurable salt is prepended to the block data before hashing. This prevents precomputed hash attacks (similar in principle to salted password hashing).

<img src="../pics/merkle-block.png" alt="dm-verity block-based Merkle tree with 256 data blocks" width="750">

The diagram above illustrates a small example with 256 data blocks (D₀–D₂₅₅). At **Level 1**, two leaf hash blocks (B0 and B1) each hold 128 digests — one per data block. At **Level 2**, a single top-level hash block T holds the two digests H₀ and H₁ (the hashes of B0 and B1), with the remaining space zero-padded. At every level, hashes are salted: each leaf digest is computed as hᵢ = Hash(salt ‖ Dᵢ), each internal digest as Hⱼ = Hash(salt ‖ Bⱼ), and the **Trusted Root Hash R** as Hash(salt ‖ T) — the hash of the entire top-level hash block, including its zero padding.

The tree depth grows slowly with device size because of the high fan-out. For a 4 GiB device, the kernel reads at most **3 hash blocks** (when uncached) to verify any single data block — making per-block verification extremely fast.

> **Implementation note:** The bottom-up walk illustrated in the earlier diagrams shows the logical structure of a Merkle proof. The actual Linux dm-verity implementation ([`verity_hash_for_block()`](https://github.com/torvalds/linux/blob/master/drivers/md/dm-verity-target.c)) traverses the hash chain **from the trusted root hash downward** through each hash-block level to reach the target data block. Previously verified hash blocks are cached, so subsequent reads of nearby blocks often require no additional hash-block I/O.

#### When Is the Tree Built?

The tree is computed **once**, during image preparation, and stored in a metadata area on the same or a separate block device. The dm-verity mapping is read-only and the protected data is expected to remain unchanged. However, the underlying physical storage may still be modified through another path — for example, by booting from a different device or writing to the raw block device. This is precisely why runtime verification is necessary: unauthorized modifications to the underlying storage are detected when the affected blocks are subsequently read.

#### Runtime Verification

At runtime, the kernel's dm-verity target uses this precomputed tree and verifies each block **on demand** — a block is checked when it is read from the underlying storage into memory, not when the device is mounted. Once a block has been verified and cached in the page cache, subsequent reads of the same block do not trigger re-verification. This keeps boot times fast even for large devices.

If a block has been modified, verification detects the mismatch. By default, the read fails with an I/O error. Alternative corruption-handling policies are also available:

| Option | Behavior |
|---|---|
| Default | Returns an I/O error |
| `ignore_corruption` | Logs corruption but allows reads |
| `restart_on_corruption` | Restarts the system |
| `panic_on_corruption` | Triggers a kernel panic |
| Forward error correction (FEC) | Attempts to recover corrupted data |

The optional `check_at_most_once` parameter reduces overhead further by checking each data block only on its first read from the underlying device, skipping re-verification even if the page is later evicted from cache and re-read. This trades security for performance in environments where the underlying storage is trusted not to change after the initial read.

### Properties

| Property | Detail |
|---|---|
| **Scope** | Entire block device (e.g., root partition) |
| **When it verifies** | On demand — each block is verified when read from the underlying storage |
| **Trust anchor** | A single root hash (must be delivered through a trusted channel) |
| **Filesystem state** | Read-only mapping — unauthorized modifications to the underlying storage are detected at read time |
| **Used by** | Android, ChromeOS, container and IoT deployments, immutable infrastructure |

### Trusting the Root Hash

The root hash itself must be protected. If an attacker can replace both the device contents and the root hash, dm-verity provides no security. In practice, the root hash is delivered through a channel that the boot chain already authenticates:

- Embedded in a signed kernel command line
- Included in a signed initramfs
- Bundled into a [Unified Kernel Image (UKI)](https://github.com/ManiAm/secure-boot/blob/master/docs/02_kernel_verify.md#the-solution-unified-kernel-images-ukis) so that the bootloader's Secure Boot signature verification covers it
- Verified natively by the kernel using a PKCS#7 signature against a trusted keyring

> **Important:** Each delivery method must be explicitly authenticated by the boot chain. An external initramfs or kernel command line is not automatically protected merely because Secure Boot is enabled — the specific boot chain must verify it. A signed UKI is the most reliable approach, because the bootloader's Secure Boot signature verification covers the kernel, command line, and initramfs together as a single signed artifact.

The relevant kernel configuration options for dm-verity signature verification are:

| Option | Purpose |
|---|---|
| `CONFIG_DM_VERITY` | Enables dm-verity support |
| `CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG` | Enables root hash signature verification |
| `CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG_SECONDARY_KEYRING` | Allows verification using the secondary trusted keyring |

When creating the dm-verity mapping, the `root_hash_sig_key_desc` parameter identifies the key containing the root hash signature.

> **Note:** Enabling signature verification support at kernel compile time does not, by itself, require every dm-verity device to have a signed root hash.

This ties dm-verity's trust back to the same chain that [Secure Boot](https://github.com/ManiAm/secure-boot) and [Kernel Module Signing](02_kernel_module_signing.md) already protect.

### When to Use dm-verity

dm-verity is ideal when the entire filesystem is immutable — for example, operating-system images, appliance firmware, or container base layers. Because the mapped device is read-only, dm-verity cannot protect files that need to change after deployment. For mutable filesystems, see [fs-verity](#fs-verity--per-file-integrity) below and [IMA](04_ima.md).


## fs-verity — Per-File Integrity

dm-verity protects an entire read-only block device — but many systems need to protect specific files on a filesystem that is otherwise writable. [fs-verity](https://docs.kernel.org/filesystems/fsverity.html) addresses this gap. It applies the same Merkle-tree verification concept as dm-verity, but at the **individual file** level on a **read-write** filesystem. It is supported on ext4, f2fs, and btrfs.

### How It Works

fs-verity must be explicitly enabled on each file you want to protect, typically through the `FS_IOC_ENABLE_VERITY` ioctl (or the `fsverity enable` command). When enabled, the kernel builds a Merkle hash tree over the file's contents and stores it alongside the file — managed by the filesystem itself, so no separate partition is needed. From that point on, the file's **contents** become read-only: any attempt to write to the file or truncate it is rejected.

File data is verified when it is loaded into the page cache, before it becomes accessible to userspace. Previously cached pages do not require re-verification. If verification fails:

| Access method | Result |
|---|---|
| `read()` | Returns `EIO` |
| `mmap()` access | Delivers `SIGBUS` |

However, fs-verity only protects the file's **data**. Filesystem operations that do not modify the data — such as renaming, deleting, replacing the file with a new one, or changing its permissions and ownership — are still permitted (subject to normal permission checks). This means an attacker could replace an fs-verity-protected file with an ordinary, unprotected file unless an additional enforcement mechanism (such as IMA appraisal or [IPE](#integrity-policy-enforcement-ipe)) prevents the unprotected file from being used.

### The fs-verity Digest

Enabling fs-verity on a file produces a per-file **fs-verity digest**. This digest is a hash of the fs-verity descriptor, which incorporates the Merkle root hash, the file size, and the hashing parameters. It uniquely identifies the file's verified contents and can be authenticated through several mechanisms:

| Mechanism | Where Verification Happens |
|---|---|
| **IMA appraisal** | Kernel verifies an IMA signature in `security.ima` using the `.ima` keyring — the IMA policy uses `digest_type=verity` with `appraise_type=sigv3` |
| **Built-in fs-verity signature verification** | Kernel verifies a PKCS#7 signature against the `.fs-verity` keyring |
| **Userspace signature verification** | A trusted application retrieves the digest using `FS_IOC_MEASURE_VERITY` and verifies its signature in userspace |
| **[IPE](#integrity-policy-enforcement-ipe)** | Kernel enforces access policies based on fs-verity digests or verified built-in signatures |
| **Known-good digest list** | A trusted policy compares the digest against a list of approved values |

> **Important:** Without authenticating the digest through one of these mechanisms, fs-verity protects against accidental corruption and unauthorized on-disk tampering, but it does not establish that a file came from a trusted publisher. Publisher authentication requires a signature or a trusted digest list.

Built-in fs-verity signature verification requires the following kernel configuration:

```
CONFIG_FS_VERITY=y
CONFIG_FS_VERITY_BUILTIN_SIGNATURES=y
```

Setting the sysctl `fs.verity.require_signatures=1` requires that all fs-verity-enabled files carry a valid built-in signature. However, this does not force ordinary files to have fs-verity enabled — unsigned files without fs-verity are still accessible. A complete system-wide authentication policy requires an additional enforcement mechanism such as [IPE](#integrity-policy-enforcement-ipe) or IMA appraisal.

### dm-verity vs. fs-verity

| Property | dm-verity | fs-verity |
|---|---|---|
| **Protection level** | Block device | Individual file |
| **Verification unit** | Data block | File data block |
| **Filesystem awareness** | No | Yes |
| **Filesystem state** | Read-only mapped device | Writable filesystem; protected file contents are read-only |
| **Hash tree** | Per mapped device | Per protected file |
| **Hash tree storage** | Same or separate block device | Filesystem-managed storage |
| **Trust anchor** | Trusted root hash | Authenticated file digest |
| **Runtime verification** | Block I/O from underlying storage | File data loaded into page cache |
| **Protects filesystem metadata** | Yes, within covered blocks | No |
| **Typical use** | Immutable OS images | Independently deployed files |

### When to Use fs-verity

fs-verity is useful when individual files need content protection on a filesystem that is otherwise writable. Common examples include:

- **Application packages** deployed independently of the OS image
- **Configuration databases** that are updated atomically by replacing the whole file
- **Individually deployed binaries** on systems where a full read-only root is not practical

> **Note:** fs-verity protects file **contents** only. It does not protect file metadata (owner, permissions, extended attributes). For metadata protection, [EVM](05_evm.md) is still needed.


## Container Image Signing

Container images pulled at runtime are not automatically covered by Secure Boot or the host root filesystem's integrity protections. Although IMA and fs-verity can protect container files locally once they are on disk, **container image signing** provides a distinct mechanism for authenticating the image and its publisher before deployment.

### Why It Matters

A containerized workload typically pulls images from a remote registry. OCI (Open Container Initiative) container images are already **content-addressed** — the image manifest references each filesystem layer by its cryptographic digest (a hash of the layer's contents) rather than by a mutable name, and TLS protects the connection to the registry. This means the image content is integrity-checked during the pull.

The problem is not the absence of integrity hashes — it is knowing whether the image came from an **authorized publisher**. Without image signing, an attacker who compromises the registry or the build pipeline could publish a malicious image with valid digests. The Linux kernel has no built-in mechanism to verify image publishers, so the responsibility falls to the container runtime and orchestration layer.

### How It Works

Container image signing relies on several components working together:

| Component | Role |
|---|---|
| **Image signing** | The image publisher signs the image's manifest digest — either with a long-lived private key, or using **keyless signing** where a short-lived certificate ties an ephemeral key to an authenticated identity (e.g., a CI/CD workflow identity via [Cosign](https://docs.sigstore.dev/cosign/signing/signing_with_containers/) and [Fulcio](https://docs.sigstore.dev/fulcio/overview/)) |
| **Signature storage** | The signature or verification bundle is stored alongside the image in the OCI registry |
| **Transparency logging** | Signing events are recorded in a transparency log such as [Rekor](https://docs.sigstore.dev/rekor/overview/), providing an auditable record that the signing occurred — this is complementary to, not a substitute for, signature storage |
| **Admission control** | Before a container starts, a policy verifies the signature against a set of trusted keys or identities and ensures the image is referenced by its immutable digest (not a mutable tag like `latest`) |

> **Important:** A valid signature establishes that the image was signed by an accepted signing identity. It does not establish that its contents are free of malware or vulnerabilities. For that, additional controls such as build provenance attestations, vulnerability scanning, and supply-chain policies are necessary.

In Kubernetes environments, admission controllers such as [Sigstore Policy Controller](https://docs.sigstore.dev/policy-controller/overview/) or [Kyverno](https://kyverno.io/) enforce signing policies by rejecting pods whose images lack a valid signature from a trusted key. These controllers are **not enabled by default** and must be explicitly installed and configured. Standalone container runtimes (such as CRI-O and Podman) can enforce similar policies through their own runtime configuration.

For implementation details on admission controllers, Sigstore, and standalone enforcement, see [Supplementary Topics — Container Image Signing](https://github.com/ManiAm/secure-boot/blob/master/misc/supplementary_topics.md#container-image-signing).


## Integrity Policy Enforcement (IPE)

[IPE](https://docs.kernel.org/admin-guide/LSM/ipe.html) is a Linux Security Module (LSM) that makes access-control decisions based on the integrity properties provided by dm-verity and fs-verity. While dm-verity and fs-verity **verify** that data has not been tampered with, they do not by themselves decide whether a file should be allowed to execute. IPE bridges that gap — it turns integrity verification into an enforcement policy.

An IPE policy can authorize execution based on:

| Property | What It Checks |
|---|---|
| `boot_verified` | Whether the file originates from the initial RAM filesystem (initramfs) |
| `dmverity_roothash` | Whether the file resides on a dm-verity device with a specific root hash |
| `dmverity_signature` | Whether the dm-verity root hash carries a valid signature |
| `fsverity_digest` | Whether the file has a specific fs-verity digest |
| `fsverity_signature` | Whether the file's fs-verity built-in signature is valid |

Here is an example policy that permits execution from three trust sources and denies everything else:

```
policy_name=Trusted_Execution policy_version=1.0.0

DEFAULT action=DENY

op=EXECUTE boot_verified=TRUE action=ALLOW
op=EXECUTE dmverity_signature=TRUE action=ALLOW
op=EXECUTE fsverity_signature=TRUE action=ALLOW
```

> **Note:** IPE requires appropriate kernel configuration, activation, and a loaded policy. This example is not a complete production policy — a production deployment must also account for shared libraries, scripts, and other access operations.

IPE is complementary to IMA appraisal, not a replacement:

| Aspect | IMA Appraisal | IPE |
|---|---|---|
| **Policy basis** | File-level rules matching on path, uid, etc. | Integrity properties of the underlying storage |
| **Trust anchor** | `security.ima` extended attribute (hash or signature) | dm-verity root hash/signature or fs-verity digest/signature |
| **Typical use** | Verifying individual files on writable partitions | Enforcing execution policies tied to verified storage |


## How These Mechanisms Fit Together

No single mechanism covers everything. Each protects a different scope, and they are designed to work as complementary layers:

| Mechanism | What It Protects | Verification Point | Scope |
|---|---|---|---|
| **[IMA](04_ima.md) Measurement** | File integrity (via hash records for remote attestation) | Policy-selected kernel hooks | Individual files |
| **[IMA](04_ima.md) Appraisal** | File content integrity (and authenticity when signatures or trusted references are used) | Policy-selected kernel hooks (blocks access in `enforce` mode) | Individual files |
| **[EVM](05_evm.md)** | Selected security-sensitive file metadata | Integrity-related operations | File metadata |
| **dm-verity** | Block-device contents | Block reads from underlying storage | Read-only block device |
| **fs-verity** | File contents (read-only after enablement) | File data loaded into page cache | Individual files |
| **IPE** | Execution and access (via integrity-based policy) | Security policy hooks | Kernel access control |
| **Container image signing** | Image authenticity and publisher identity | Image pull or admission | OCI images |

A fully protected system might combine these layers as follows:

- **dm-verity** for the immutable OS partition
- **IMA and EVM** for files on writable partitions
- **fs-verity** for independently deployed application packages
- **IPE** for execution policies tied to verified storage
- **Container image signing** for any containerized workloads

## References

- [dm-verity kernel documentation](https://docs.kernel.org/admin-guide/device-mapper/verity.html) — device-mapper verity target
- [fs-verity kernel documentation](https://docs.kernel.org/filesystems/fsverity.html) — per-file integrity via Merkle trees
- [Integrity Policy Enforcement (IPE)](https://docs.kernel.org/admin-guide/LSM/ipe.html) — kernel LSM for integrity-based access control
- [Linux IMA policy specification](https://github.com/torvalds/linux/blob/master/Documentation/ABI/testing/ima_policy) — IMA policy syntax and options
- [`veritysetup`](https://man7.org/linux/man-pages/man8/veritysetup.8.html) — userspace tool for creating and managing dm-verity devices
- [`dm-verity-target.c`](https://github.com/torvalds/linux/blob/master/drivers/md/dm-verity-target.c) — kernel source for dm-verity verification logic
- [Sigstore](https://www.sigstore.dev/) — open-source project for signing, verifying, and protecting software supply chains
- [OCI Image Manifest Specification](https://github.com/opencontainers/image-spec/blob/main/manifest.md) — how container images reference content by digest

---

[← Previous: EVM](05_evm.md) · [Next: Inspecting Kernel Module Signing →](07_module_signing_inspection_lab.md)
