"""
Failure-pattern knowledge base.

Each pattern encodes a real-world Linux failure signature observed in
enterprise fleets: boot chain, storage, encryption, kernel, identity,
and network categories. Patterns are plain data so the engine stays
auditable and easy to extend — add a dict, get a detection.
"""

import re

PATTERNS = [
    # ── Boot chain ───────────────────────────────────────────────────────
    {
        "id": "BOOT-001",
        "category": "Boot Failure",
        "severity": "critical",
        "name": "GRUB out-of-memory loading initrd",
        "regex": r"error:\s*out of memory.*(initrd|initial ramdisk)|Loading initial ramdisk.*out of memory",
        "root_cause": "GRUB cannot allocate memory to load the initramfs — commonly an oversized initrd, firmware memory-map issues after a BIOS update, or driver hooks inflating the image.",
        "action": "Compare initrd size against working peers; check BIOS/firmware changes; rebuild initramfs without optional hooks; verify with a Live USB.",
    },
    {
        "id": "BOOT-002",
        "category": "Boot Failure",
        "severity": "critical",
        "name": "Kernel panic — unable to mount root",
        "regex": r"Kernel panic - not syncing.*(VFS|unable to mount root|no working init)",
        "root_cause": "Root filesystem not reachable from initramfs — missing storage/encryption driver, wrong root= parameter, or LVM/RAID not assembled.",
        "action": "Boot with break=mount to inspect initramfs; confirm required modules are bundled; validate /etc/fstab and kernel cmdline.",
    },
    {
        "id": "BOOT-003",
        "category": "Boot Failure",
        "severity": "high",
        "name": "Missing LVM physical volume",
        "regex": r"(Couldn't find device with uuid|WARNING: Device for PV .* not found|missing physical volume)",
        "root_cause": "LVM metadata references a PV the kernel can't see — device renamed, disk removed, or encryption layer not opened before vgchange.",
        "action": "Run pvs/vgs from rescue; check crypttab ordering; restore LVM metadata from /etc/lvm/archive if corrupted.",
    },
    # ── Disk encryption ─────────────────────────────────────────────────
    {
        "id": "CRYPT-001",
        "category": "Disk Encryption",
        "severity": "critical",
        "name": "Encryption agent cannot locate key partition",
        "regex": r"unable to locate (sdspace|keyslot|key partition)[:\s]*(/dev/\S+)?",
        "root_cause": "The encryption agent's metadata partition is missing or renumbered — often after a reimage or partition-table change.",
        "action": "Do NOT reimage before confirming the vendor key partition layout; capture full lsblk -f and partition table for vendor review.",
    },
    {
        "id": "CRYPT-002",
        "category": "Disk Encryption",
        "severity": "high",
        "name": "LUKS unlock failure",
        "regex": r"(cryptsetup.*(failed|No key available)|device-mapper: crypt:.*failed)",
        "root_cause": "Wrong passphrase/keyfile, damaged LUKS header, or missing dm-crypt kernel support in initramfs.",
        "action": "Test header with cryptsetup luksDump; restore header backup if available; verify dm_crypt module inclusion.",
    },
    # ── Kernel / drivers ────────────────────────────────────────────────
    {
        "id": "KERN-001",
        "category": "Kernel",
        "severity": "medium",
        "name": "Tainted kernel — out-of-tree modules",
        "regex": r"(module verification failed|taints kernel|loading out-of-tree module)",
        "root_cause": "Unsigned or out-of-tree modules (e.g. ZFS/vendor drivers) taint the kernel — complicates vendor support and can mask real faults.",
        "action": "Inventory tainting modules (cat /proc/sys/kernel/tainted); confirm they are required; document for vendor support cases.",
    },
    {
        "id": "KERN-002",
        "category": "Kernel",
        "severity": "high",
        "name": "Driver not available for running kernel",
        "regex": r"(modprobe: FATAL: Module \S+ not found in directory /lib/modules|no driver for kernel \S+)",
        "root_cause": "A required third-party driver was not built/bundled for the running kernel — common when installers download drivers at runtime and the network path is blocked.",
        "action": "Check whether the installer requires online driver retrieval; pre-stage drivers for firewall-restricted machines; pin kernel versions until vendor support catches up.",
    },
    # ── Storage / NVMe ──────────────────────────────────────────────────
    {
        "id": "STOR-001",
        "category": "Hardware",
        "severity": "medium",
        "name": "NVMe nested/overlapping partition warning",
        "regex": r"(nvme\S+:\s*p\d+ size \d+ extends beyond EOD|partition table partially beyond EOD|nested partition)",
        "root_cause": "Partition table inconsistency on NVMe — stale metadata from previous imaging or firmware-reported size mismatch.",
        "action": "Verify with parted/gdisk against drive-reported capacity; re-create partition table if safe; check drive firmware level.",
    },
    {
        "id": "STOR-002",
        "category": "Filesystem",
        "severity": "high",
        "name": "Filesystem errors / read-only remount",
        "regex": r"(EXT4-fs error|XFS \(.*\): Corruption|Remounting filesystem read-only)",
        "root_cause": "Filesystem corruption from unclean shutdowns, failing media, or an encryption/IO layer fault beneath the filesystem.",
        "action": "Schedule fsck/xfs_repair from rescue; review SMART data; correlate with encryption-layer logs before blaming the disk.",
    },
    # ── Identity / AD ───────────────────────────────────────────────────
    {
        "id": "IDNT-001",
        "category": "Identity",
        "severity": "high",
        "name": "AD client cannot discover domain controller",
        "regex": r"(Unable to locate domain controller|adclient.*cannot contact|Failed to find (a )?(writable )?domain controller)",
        "root_cause": "DNS SRV/SCP discovery failure — stale DNS dynamic updates, decommissioned DC still referenced, or missing service connection point.",
        "action": "Trace DNS SRV records and dynamic-update path end-to-end; verify SCP objects in AD; flush client caches after fixing.",
    },
    {
        "id": "IDNT-002",
        "category": "Identity",
        "severity": "medium",
        "name": "Kerberos clock skew",
        "regex": r"(Clock skew too great|KRB5KRB_AP_ERR_SKEW)",
        "root_cause": "System clock drifted beyond the Kerberos tolerance (default 5 min) — NTP misconfiguration or dead time source.",
        "action": "Point chrony/ntpd at domain time source; verify with timedatectl; re-test kinit.",
    },
    # ── Network / services ──────────────────────────────────────────────
    {
        "id": "NET-001",
        "category": "Network",
        "severity": "medium",
        "name": "Blocked outbound dependency",
        "regex": r"(Connection timed out.*(s3\.|amazonaws\.com|https?://)|curl: \(28\)|Could not resolve host)",
        "root_cause": "A component depends on outbound connectivity (driver/package download) blocked by firewall or proxy policy.",
        "action": "Identify the exact endpoint required; either whitelist it or pre-stage the artifact offline; document as a deployment pre-check.",
    },
    {
        "id": "SVC-001",
        "category": "Stability",
        "severity": "medium",
        "name": "Service crash loop",
        "regex": r"(systemd\[\d+\]: \S+ failed with result|Start request repeated too quickly|core dumped)",
        "root_cause": "A daemon is crash-looping — bad config, missing dependency, or resource exhaustion.",
        "action": "journalctl -u <unit> for first failure (not the loop); check limits and dependencies; capture core dump if repeatable.",
    },
]

HOST_RE = re.compile(r"^\w{3}\s+\d+\s+[\d:]+\s+(\S+)\s")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SERIAL_RE = re.compile(r"\b(?:Serial(?:\s*Number)?|S/N)[:\s]+([A-Z0-9\-]{5,})", re.I)
