// SPDX-License-Identifier: GPL-2.0-or-later

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::display::format_size;
use crate::hash;
use crate::image;
use crate::mtd::{self, MtdDevice};
use crate::ubi;
use crate::uenv::{self, LOADER_SIZE, PAGE_SIZE, PEB2_OFFSET, PEB5_OFFSET, PEB_SIZE};

pub const BACKUP_PATH: &str = "/tmp/tewa1108v-loader-backup.bin";
pub const UNINSTALL_BACKUP_PATH: &str = "/tmp/tewa1108v-loader-pre-uninstall-backup.bin";

#[derive(Debug, Clone, Serialize)]
pub struct InstallReport {
    pub ok: bool,
    pub message: String,
    pub uboot_size: usize,
    pub uboot_sha256: String,
    pub uboot_banner: String,
    pub uboot_model: Option<String>,
    pub uboot_vol_id: i32,
    pub uboot_reserved_pebs: u64,
    pub mode_vol_id: i32,
    pub env_vol_id: i32,
    pub env_r_vol_id: i32,
    pub env_seeded: bool,
    pub old_uenv_crc: String,
    pub new_uenv_crc: String,
    pub new_uenv_active_bytes: usize,
    pub backup_path: String,
    pub backup_sha256: String,
    pub name_prefix: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SimpleReport {
    pub ok: bool,
    pub message: String,
    pub old_uenv_crc: Option<String>,
    pub new_uenv_crc: Option<String>,
}

pub fn kernel_release() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn backup_exists() -> bool {
    Path::new(BACKUP_PATH).is_file()
}

pub fn backup_filename() -> String {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("tewa1108v-loader-backup-{stamp}.bin")
}

fn require_root() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("This operation requires root privileges".to_string());
    }
    Ok(())
}

fn verify_loader_geometry(device: &MtdDevice) -> Result<(), String> {
    let target = device.partition.path.display();
    if device.partition.size != LOADER_SIZE as u64
        || device.erase_size != PEB_SIZE as u64
        || device.write_size != PAGE_SIZE as u64
        || !device.is_nand()
    {
        return Err(format!(
            "{target} does not match expected TEWA-1108V loader NAND geometry: \
             size {}, eraseblock {}, page {}, type {}",
            device.partition.size, device.erase_size, device.write_size, device.mtd_type
        ));
    }
    Ok(())
}

fn write_backup_file(path: &str, data: &[u8]) -> Result<String, String> {
    let mut file =
        File::create(path).map_err(|e| format!("Creating backup {path} failed: {e}"))?;
    file.write_all(data)
        .map_err(|e| format!("Writing backup {path} failed: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("Syncing backup {path} failed: {e}"))?;
    let meta = fs::metadata(path).map_err(|e| format!("Stat backup {path} failed: {e}"))?;
    if meta.len() != data.len() as u64 {
        return Err(format!(
            "Backup {path} size mismatch: wrote {}, expected {}",
            meta.len(),
            data.len()
        ));
    }
    Ok(hash::sha256_hex(data))
}

pub fn check_system() -> Result<String, String> {
    let mut out = String::new();
    let euid = unsafe { libc::geteuid() };
    out.push_str(&format!(
        "kernel: {}\nuid: {euid}\n",
        kernel_release().unwrap_or_else(|| "unknown".to_string())
    ));

    let all_mtd = mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
    let physical = mtd::physical_partitions(&all_mtd);
    let gluebi_count = all_mtd.len() - physical.len();
    out.push_str(&format!(
        "physical MTD partitions: {} (skipped {gluebi_count} gluebi)\n",
        physical.len()
    ));
    for p in &physical {
        out.push_str(&format!(
            "  mtd{}: \"{}\" size={} erase={} writable={}\n",
            p.index,
            p.name,
            format_size(p.size),
            format_size(p.erase_size),
            if p.writeable() { "yes" } else { "no" }
        ));
    }

    match mtd::find_loader_partition(&all_mtd) {
        Ok(loader_part) => match MtdDevice::open_readonly(loader_part.clone()) {
            Ok(dev) => {
                if let Err(err) = verify_loader_geometry(&dev) {
                    out.push_str(&format!("loader geometry: ERROR: {err}\n"));
                } else {
                    let mut buf = vec![0u8; LOADER_SIZE];
                    match dev.read_exact_at(0, &mut buf) {
                        Ok(()) => match uenv::inspect_loader(&buf) {
                            Ok((info, _, _)) => {
                                out.push_str(&format!(
                                    "loader uEnv: copy0=0x{:08x} copy1=0x{:08x} match={} active={} B (< {})\n",
                                    info.copy0_crc,
                                    info.copy1_crc,
                                    info.copies_match,
                                    info.copy0_active_bytes,
                                    uenv::UENV_MAX_ACTIVE_BYTES
                                ));
                                out.push_str(&format!("loader bootcmd: {}\n", info.bootcmd));
                                out.push_str(&format!(
                                    "migrated: {}\n",
                                    if info.already_migrated { "yes" } else { "no" }
                                ));
                                let b5 = dev.check_eraseblock_good(PEB5_OFFSET as u64);
                                let b2 = dev.check_eraseblock_good(PEB2_OFFSET as u64);
                                out.push_str(&format!(
                                    "PEB 5 badblock check: {}\nPEB 2 badblock check: {}\n",
                                    if b5.is_ok() { "good" } else { "BAD" },
                                    if b2.is_ok() { "good" } else { "BAD" }
                                ));
                            }
                            Err(err) => out.push_str(&format!("loader uEnv: ERROR: {err}\n")),
                        },
                        Err(err) => out.push_str(&format!("loader read: ERROR: {err}\n")),
                    }
                }
            }
            Err(err) => out.push_str(&format!("loader open: ERROR: {err}\n")),
        },
        Err(err) => out.push_str(&format!("loader: ERROR: {err}\n")),
    }

    match ubi::discover_ubi0() {
        Ok((info, vols)) => {
            out.push_str(&format!(
                "ubi0: leb={} avail_pebs={} total_pebs={} bad_pebs={}\n",
                format_size(info.leb_size),
                info.avail_eraseblocks,
                info.total_eraseblocks,
                info.bad_peb_count
            ));
            for v in vols {
                out.push_str(&format!(
                    "  ubi0_{}: \"{}\" type={} data={} reserved_ebs={}\n",
                    v.vol_id,
                    v.name,
                    v.vol_type,
                    format_size(v.data_bytes),
                    v.reserved_ebs
                ));
            }
        }
        Err(err) => out.push_str(&format!("ubi0: ERROR: {err}\n")),
    }
    Ok(out)
}

pub fn dry_run(upload: Option<&[u8]>) -> Result<String, String> {
    let mut out = String::new();

    let all_mtd = mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
    let loader_part = mtd::find_loader_partition(&all_mtd)?;
    let dev = MtdDevice::open_readonly(loader_part)
        .map_err(|e| format!("Opening loader read-only failed: {e}"))?;
    verify_loader_geometry(&dev)?;
    dev.check_eraseblock_good(PEB5_OFFSET as u64)?;
    dev.check_eraseblock_good(PEB2_OFFSET as u64)?;

    let mut current = vec![0u8; LOADER_SIZE];
    dev.read_exact_at(0, &mut current)
        .map_err(|e| format!("Reading loader failed: {e}"))?;
    let hg = uenv::is_hg_layout(&current);
    out.push_str(&format!("board loader layout: {}\n", if hg { "HG5382A3 (uEnv @ 0x40000, 0xb5000)" } else { "TEWA-1108V" }));

    if let Some(data) = upload {
        let img = image::validate_uboot(data)?;
        out.push_str(&format!(
            "image: OK ({} bytes, sha256={}, banner=\"{}\", model={:?})\n",
            img.size, img.sha256, img.banner, img.model
        ));
        if hg && img.size > 0 {
            // Verify image is linked at 0x06000000 for HG (non-destructive check).
            let text_base = if data.len() > 16 { u64::from_le_bytes(data[8..16].try_into().unwrap()) } else { 0 };
            out.push_str(&format!("image TEXT_BASE field: 0x{text_base:x} (expected 0x6000000 for HG)\n"));
            if text_base != 0x0600_0000 {
                return Err(format!(
                    "HG U-Boot must be linked at 0x06000000 (found 0x{text_base:x}); 0x01000000 would overwrite the running OEM U-Boot"
                ));
            }
        }
    }

    let plan = uenv::plan_install(&current)?;
    out.push_str(&format!(
        "loader plan: OK (copy0=0x{:08x} copy1=0x{:08x} -> new=0x{:08x}, active={} B < {})\n",
        plan.old_copy0_crc, plan.old_copy1_crc, plan.new_crc, plan.new_active_bytes, uenv::UENV_MAX_ACTIVE_BYTES
    ));
    out.push_str(&format!("bootcmd: \"{}\" -> \"{}\"\n", plan.old_bootcmd, plan.new_bootcmd));
    let chain_key = if hg { "hg5382a3_chain" } else { "tewa_chain" };
    let go_key = if hg { "hg5382a3_go" } else { "tewa_go" };
    out.push_str(&format!("{chain_key}: {}\n", plan.base_env.get(chain_key.as_bytes()).map(|_| "see below").unwrap_or("-")));
    // Show the exact patched chain strings from the encoded plan:
    let patched_env = uenv::UEnv::parse(&plan.peb2[..uenv::UENV_RECORD_SIZE]).map_err(|e| e.to_string())?;
    for k in ["stock_boot", go_key, chain_key] {
        if let Some(v) = patched_env.get(k.as_bytes()) {
            out.push_str(&format!("  {k}={}\n", String::from_utf8_lossy(v)));
        }
    }
    out.push_str("sibling checks: all non-uEnv bytes in PEB 2 & PEB 5 verified byte-identical\n");

    if hg {
        // TEWA-1108V-style clean rebuild plan.
        let (ubi_info, vols) = ubi::discover_ubi0()?;
        out.push_str(&format!(
            "ubi0 before rebuild: leb={} avail_pebs={} total_pebs={}\n",
            ubi_info.leb_size, ubi_info.avail_eraseblocks, ubi_info.total_eraseblocks
        ));

        // Partitions that get erased to 0xFF so `image` (253 MiB) grows over them.
        for name in ["ipg", "factory"] {
            if let Some(p) = all_mtd.iter().find(|p| p.name == name && !p.is_gluebi()) {
                out.push_str(&format!(
                    "will erase MTD partition {name} ({} MiB) -> 0xFF (absorbed into image 253 MiB)\n",
                    p.size >> 20
                ));
            }
        }
        // OEM OS volumes to remove (FLD chain kept).
        let mut freed = 0u64;
        for (name, id) in ubi::HG_OEM_OS_VOLUMES {
            if let Some(v) = vols.iter().find(|v| v.name == *name && v.vol_id == *id) {
                out.push_str(&format!(
                    "will remove OEM volume {name} (vol_id={}, reserved={} PEBs)\n",
                    v.vol_id, v.reserved_ebs
                ));
                freed += v.reserved_ebs;
            }
        }
        for (name, _) in ubi::HG_OEM_OS_VOLUMES {
            if vols.iter().any(|v| v.name == *name) && !vols.iter().any(|v| v.name == *name && ubi::HG_OEM_OS_VOLUMES.iter().any(|(n, _)| n == name)) {
                out.push_str(&format!("note: volume {name} present at unexpected vol_id\n"));
            }
        }
        let kept: Vec<&str> = ["metadata1", "metadata2", "bootfs1", "bootfs2"]
            .into_iter()
            .filter(|n| vols.iter().any(|v| v.name == *n))
            .collect();
        out.push_str(&format!("will keep FLD chain volumes: {:?}\n", kept));

        let avail_after = ubi_info.avail_eraseblocks + freed;
        let leb = ubi_info.leb_size;
        let owrt_pebs = upload.map(|_| 0u64).unwrap_or(0);
        let _ = owrt_pebs;
        let uboot_pebs = upload.map(|d| ubi::uboot_reserved_pebs(d.len(), leb)).transpose()?.unwrap_or(10);
        // owrt ~112 PEBs for 14.2 MiB FIT, factory 1, mode/env/env_r 3
        let need = uboot_pebs + 112 + 1 + 3;
        out.push_str(&format!(
            "est. PEBs: avail after removing OEM OS volumes = {avail_after}, need {need} (uboot={uboot_pebs} + owrt~112 + factory=1 + mode/env/r=3)\n"
        ));
        out.push_str(&format!(
            "rootfs_data: all remaining PEBs (~{}) + embedded empty UBIFS image\n",
            avail_after.saturating_sub(need)
        ));
        out.push_str(&format!(
            "mtparts -> \"{}\" (image grows from 164 MiB to 253 MiB on reboot)\n",
            uenv::HG_MTDPARTS
        ));
        out.push_str(&format!(
            "plan: {} -> {}\n",
            if avail_after >= need { "FITS" } else { "INSUFFICIENT" },
            if avail_after >= need { "ready to --install-hg" } else { "not enough space" }
        ));
    } else {
        let (ubi_info, _vols) = ubi::discover_ubi0()?;
        out.push_str(&format!("ubi0: OK (leb={}, available={} PEBs)\n", format_size(ubi_info.leb_size), ubi_info.avail_eraseblocks));
    }

    out.push_str("dry-run complete: no flash or UBI changes were made\n");
    Ok(out)
}

pub fn install(upload: &[u8]) -> Result<InstallReport, String> {
    require_root()?;
    let img = image::validate_uboot(upload)?;

    let all_mtd = mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
    let loader_part = mtd::find_loader_partition(&all_mtd)?;
    if !loader_part.writeable() {
        return Err(format!(
            "{} is read-only (MTD_WRITEABLE is clear)",
            loader_part.path.display()
        ));
    }
    let dev = MtdDevice::open(loader_part)
        .map_err(|e| format!("Opening loader read-write failed: {e}"))?;
    verify_loader_geometry(&dev)?;

    let mut current = vec![0u8; LOADER_SIZE];
    dev.read_exact_at(0, &mut current)
        .map_err(|e| format!("Reading loader failed: {e}"))?;

    let plan = uenv::plan_install(&current)?;
    dev.check_eraseblock_good(PEB5_OFFSET as u64)?;
    dev.check_eraseblock_good(PEB2_OFFSET as u64)?;

    let backup_sha256 = write_backup_file(BACKUP_PATH, &current)?;

    // Phase A: install & SHA-256 verify UBI volumes FIRST before touching loader!
    let names = ubi::PersistNames::tewa();
    let phase_a = ubi::install_phase_a_volumes(upload, &plan.base_env, &names)?;

    // Phase B: write PEB 5 FIRST, verify full 128 KiB readback; ONLY THEN write PEB 2.
    dev.write_eraseblock(PEB5_OFFSET as u64, &plan.peb5)
        .map_err(|e| {
            format!(
                "Phase B failed writing PEB 5 (0x{PEB5_OFFSET:06x}): {e}. \
                 PEB 2 was NOT modified. Backup is at {BACKUP_PATH}."
            )
        })?;

    dev.write_eraseblock(PEB2_OFFSET as u64, &plan.peb2)
        .map_err(|e| {
            format!(
                "Phase B failed writing PEB 2 (0x{PEB2_OFFSET:06x}): {e}. \
                 PEB 5 was updated; use rollback to restore both PEBs from {BACKUP_PATH}."
            )
        })?;

    unsafe { libc::sync() };

    let message = format!(
        "Migration complete! U-Boot {} ({}) installed to tewa_uboot (vol {}, {} PEBs, SHA-256 verified); \
         tewa_mode (vol {}), tewa_env (vol {}), tewa_env_r (vol {}); \
         loader PEB 5 then PEB 2 updated & 128 KiB readback verified (CRC 0x{:08x} -> 0x{:08x}). \
         Pre-flash backup saved at {BACKUP_PATH}.",
        format_size(img.size as u64),
        img.banner,
        phase_a.uboot_vol_id,
        phase_a.uboot_reserved_pebs,
        phase_a.mode_vol_id,
        phase_a.env_vol_id,
        phase_a.env_r_vol_id,
        plan.old_copy0_crc,
        plan.new_crc,
    );

    Ok(InstallReport {
        ok: true,
        message,
        uboot_size: img.size,
        uboot_sha256: img.sha256,
        uboot_banner: img.banner,
        uboot_model: img.model,
        uboot_vol_id: phase_a.uboot_vol_id,
        uboot_reserved_pebs: phase_a.uboot_reserved_pebs,
        mode_vol_id: phase_a.mode_vol_id,
        env_vol_id: phase_a.env_vol_id,
        env_r_vol_id: phase_a.env_r_vol_id,
        env_seeded: phase_a.env_seeded,
        old_uenv_crc: format!("0x{:08x}", plan.old_copy0_crc),
        new_uenv_crc: format!("0x{:08x}", plan.new_crc),
        new_uenv_active_bytes: plan.new_active_bytes,
        backup_path: BACKUP_PATH.to_string(),
        backup_sha256,
        name_prefix: names.prefix.clone(),
    })
}

/// HG5382A3 full install: TEWA-1108V-style clean rebuild.
///
///   1. Re-layout: the stock `ipg` (87 MiB) and raw `factory` (2 MiB) MTD
///      partitions are erased to 0xFF (after detaching ubi1), so the `image`
///      UBI partition (DTS: 0x200000..0xff00000, 253 MiB) can grow over them
///      on the next boot without any ubiformat -- the existing UBI metadata is
///      kept in place and the erased PEBs become free PEBs.
///   2. Remove the OEM OS volumes from ubi0 (`rootfs1`, `rootfs2`, `felix1`,
///      `felix2`); the FLD boot chain is kept (`metadata1/2`, `bootfs1/2`).
///   3. Create `hg5382a3_uboot` / `mode` / `env` / `env_r`, `owrt`,
///      `factory` and `rootfs_data` (dynamic, all remaining space, with an
///      embedded empty UBIFS image so OpenWrt gets a writable overlay).
///   4. Rewrite the loader uEnv (PEB 5 then PEB 2): `bootcmd=run
///      hg5382a3_chain`, `hg5382a3_chain`/`hg5382a3_go`, and the TEWA-style
///      `mtdparts=brcmnand.0:2097152(loader),265289728@2097152(image),1048576@267386880(rsvd)`.
///   5. Set `hg5382a3_mode` to 0 (custom) so the next boot chain-loads the
///      new U-Boot directly.
pub fn install_hg(
    upload: &[u8],
    openwrt: &[u8],
    factory: &[u8],
    _remove_b_volumes: bool,
) -> Result<String, String> {
    require_root()?;
    let img = image::validate_uboot(upload)?;
    if img.size != upload.len() {
        return Err("image size mismatch".into());
    }
    let text_base = u64::from_le_bytes(upload[8..16].try_into().unwrap());
    if text_base != 0x0600_0000 {
        return Err(format!("Refusing: U-Boot TEXT_BASE is 0x{text_base:x}, expected 0x06000000"));
    }
    if openwrt.len() < 64 || openwrt[0..4] != [0xd0, 0x0d, 0xfe, 0xed] {
        return Err("openwrt image is not a FIT image (missing d00dfeed magic)".into());
    }
    if factory.len() != 65536 || &factory[0..12] != b"TEWA1108VFAC" {
        return Err("factory image must be 65536 bytes starting with TEWA1108VFAC".into());
    }

    let all_mtd = mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
    let loader_part = mtd::find_loader_partition(&all_mtd)?;
    if !loader_part.writeable() {
        return Err("loader MTD is read-only".into());
    }
    let dev = MtdDevice::open(loader_part).map_err(|e| format!("Opening loader rw failed: {e}"))?;
    verify_loader_geometry(&dev)?;

    let mut current = vec![0u8; LOADER_SIZE];
    dev.read_exact_at(0, &mut current).map_err(|e| format!("Reading loader failed: {e}"))?;
    if !uenv::is_hg_layout(&current) {
        return Err("Loader is not the HG5382A3 uEnv layout; refusing to run HG installer".into());
    }
    let plan = uenv::plan_install(&current)?;
    dev.check_eraseblock_good(PEB5_OFFSET as u64)?;
    dev.check_eraseblock_good(PEB2_OFFSET as u64)?;
    let _backup_sha256 = write_backup_file(BACKUP_PATH, &current)?;

    // Preconditions: FLD boot chain must be intact and we need enough PEBs.
    {
        let (info, vols) = ubi::discover_ubi0()?;
        for required in ["metadata1", "metadata2", "bootfs1"] {
            if !vols.iter().any(|v| v.name == required) {
                return Err(format!(
                    "Refusing: core FLD volume '{required}' is missing from ubi0"
                ));
            }
        }
        let leb = info.leb_size;
        let free_after_removal = info.avail_eraseblocks
            + vols
                .iter()
                .filter(|v| {
                    ubi::HG_OEM_OS_VOLUMES
                        .iter()
                        .any(|(n, id)| *n == v.name && *id == v.vol_id)
                })
                .map(|v| v.reserved_ebs)
                .sum::<u64>();
        let need = ubi::uboot_reserved_pebs(upload.len(), leb)?
            + (openwrt.len() as u64).div_ceil(leb)
            + 3 /* mode/env/env_r */
            + 2; /* factory + slack */
        if free_after_removal < need + 16 {
            return Err(format!(
                "Not enough UBI space: need ~{need} PEBs after removing OEM OS volumes, have {free_after_removal}"
            ));
        }
    }

    // ---- Step 1: erase the old ipg (ubi1) + raw factory partitions ----
    let mut erased = Vec::new();
    if let Ok(ipg) = mtd::find_named_physical(&all_mtd, "ipg") {
        // ubi1 is normally attached to ipg -> detach before erasing.
        ubi::detach_ubi(1)?;
        let d = MtdDevice::open(ipg.clone())
            .map_err(|e| format!("Opening ipg MTD failed: {e}"))?;
        d.erase_all(&mut |_d, _t| {})
            .map_err(|e| format!("Erasing ipg partition failed: {e}"))?;
        erased.push(format!("{} ({} MiB)", ipg.name, ipg.size >> 20));
    }
    if let Ok(fac_raw) = mtd::find_named_physical(&all_mtd, "factory") {
        if fac_raw.size >= 0x20_0000 && fac_raw.name == "factory" {
            let d = MtdDevice::open(fac_raw.clone())
                .map_err(|e| format!("Opening raw factory MTD failed: {e}"))?;
            d.erase_all(&mut |_d, _t| {})
                .map_err(|e| format!("Erasing raw factory partition failed: {e}"))?;
            erased.push(format!("{} raw ({} MiB)", fac_raw.name, fac_raw.size >> 20));
        }
    }

    // ---- Step 2: remove OEM OS volumes (keep FLD chain) ----
    let removed = ubi::remove_hg_oem_os_volumes()?;

    // ---- Step 3: create our volumes ----
    let names = ubi::PersistNames::hg5382a3();
    let pa = ubi::install_phase_a_volumes(upload, &plan.base_env, &names)?;
    // Start in STOK guard?  We removed the OEM OS, so go straight to custom mode.
    write_mode_volume_value(0)?;

    let (owrt_id, owrt_pebs) = ubi::install_named_data_volume("owrt", openwrt, 24, true)?;
    let (fac_id, fac_pebs) = ubi::install_named_data_volume("factory", factory, 26, true)?;

    // rootfs_data: dynamic volume with all remaining PEBs + embedded UBIFS image.
    let (rootfs_data_id, rootfs_data_pebs) = ubi::install_rootfs_data_volume()?;

    // ---- Step 4: loader uEnv (PEB 5 then PEB 2) ----
    dev.write_eraseblock(PEB5_OFFSET as u64, &plan.peb5)
        .map_err(|e| format!("Phase B PEB5 failed (loader untouched in PEB2): {e}"))?;
    dev.write_eraseblock(PEB2_OFFSET as u64, &plan.peb2)
        .map_err(|e| format!("Phase B PEB2 failed (PEB5 already written): {e}"))?;
    unsafe { libc::sync() };

    Ok(format!(
        "HG5382A3 TEWA-1108V-style install done.\n  - erased: {:?}\n  - removed OEM volumes: {:?}\n  - hg5382a3_uboot vol {} ({} PEBs, sha256 {})\n  - hg5382a3_mode/env/env_r vols {}/{}/{}\n  - owrt vol {} ({} PEBs, {} B FIT)\n  - factory vol {} ({} PEBs, 64 KiB)\n  - rootfs_data vol {} ({} PEBs, embedded UBIFS)\n  - loader uEnv: bootcmd \"{}\" -> \"{}\"\n  - loader PEB5/PEB2 written & verified; backup {}\n  - mtdparts -> {} (reboot to let the image partition grow to 253 MiB)",
        erased, removed,
        pa.uboot_vol_id, pa.uboot_reserved_pebs, pa.uboot_sha256,
        pa.mode_vol_id, pa.env_vol_id, pa.env_r_vol_id,
        owrt_id, owrt_pebs, openwrt.len(),
        fac_id, fac_pebs,
        rootfs_data_id, rootfs_data_pebs,
        plan.old_bootcmd, plan.new_bootcmd,
        BACKUP_PATH, uenv::HG_MTDPARTS,
    ))
}

/// Two-stage HG5382A3 install -- Stage 1 (runs under the stock OEM Linux).
///
/// Only does what the live OEM system allows:
///   * removes the unused B-set OEM volumes (`rootfs2`, `felix2`);
///   * creates the `hg5382a3_*` persist volumes, `owrt`, `factory`, ...
///   * patches the loader uEnv to chain into the new U-Boot, **keeping the
///     stock 164 MiB mtdparts** so the OEM TPL can still attach the old UBI.
/// It does NOT erase `ipg`/`factory` (they are still in use/mounted) and does
/// not write the 253 MiB mtdparts.
pub fn install_hg_stage1(
    upload: &[u8],
    openwrt: &[u8],
    factory: &[u8],
) -> Result<String, String> {
    require_root()?;
    let img = image::validate_uboot(upload)?;
    if img.size != upload.len() {
        return Err("image size mismatch".into());
    }
    let text_base = u64::from_le_bytes(upload[8..16].try_into().unwrap());
    if text_base != 0x0600_0000 {
        return Err(format!(
            "Refusing: U-Boot TEXT_BASE is 0x{text_base:x}, expected 0x06000000"
        ));
    }
    if openwrt.len() < 64 || openwrt[0..4] != [0xd0, 0x0d, 0xfe, 0xed] {
        return Err("openwrt image is not a FIT image (missing d00dfeed magic)".into());
    }
    if factory.len() != 65536 || &factory[0..12] != b"TEWA1108VFAC" {
        return Err("factory image must be 65536 bytes starting with TEWA1108VFAC".into());
    }

    let all_mtd = mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
    let loader_part = mtd::find_loader_partition(&all_mtd)?;
    if !loader_part.writeable() {
        return Err("loader MTD is read-only".into());
    }
    let dev = MtdDevice::open(loader_part).map_err(|e| format!("Opening loader rw failed: {e}"))?;
    verify_loader_geometry(&dev)?;

    let mut current = vec![0u8; LOADER_SIZE];
    dev.read_exact_at(0, &mut current).map_err(|e| format!("Reading loader failed: {e}"))?;
    if !uenv::is_hg_layout(&current) {
        return Err("Loader is not the HG5382A3 uEnv layout; refusing to run HG installer".into());
    }
    let plan = uenv::plan_install_stage1(&current)?;
    dev.check_eraseblock_good(PEB5_OFFSET as u64)?;
    dev.check_eraseblock_good(PEB2_OFFSET as u64)?;
    let _backup_sha256 = write_backup_file(BACKUP_PATH, &current)?;

    // Preconditions: FLD boot chain intact + enough PEBs once the unmounted B-set is gone.
    {
        let (info, vols) = ubi::discover_ubi0()?;
        for required in ["metadata1", "metadata2", "bootfs1"] {
            if !vols.iter().any(|v| v.name == required) {
                return Err(format!("Refusing: core FLD volume '{required}' is missing from ubi0"));
            }
        }
        let leb = info.leb_size;
        let free_after = info.avail_eraseblocks
            + vols
                .iter()
                .filter(|v| {
                    ubi::HG_OEM_OS_VOLUMES
                        .iter()
                        .any(|(n, id)| *n == v.name && *id == v.vol_id)
                })
                .map(|v| v.reserved_ebs)
                .sum::<u64>();
        let need = ubi::uboot_reserved_pebs(upload.len(), leb)?
            + (openwrt.len() as u64).div_ceil(leb)
            + 3
            + 2;
        if free_after < need + 16 {
            return Err(format!(
                "Not enough UBI space (stage 1): need ~{need} PEBs, have {free_after}"
            ));
        }
    }

    // Remove only volumes that are not currently mounted (rootfs2, felix2).
    let removed = ubi::remove_unmounted_hg_oem_os_volumes()?;

    // Create/refresh the persist + payload volumes.
    let names = ubi::PersistNames::hg5382a3();
    let pa = ubi::install_phase_a_volumes(upload, &plan.base_env, &names)?;
    write_mode_volume_value(0)?;
    let (owrt_id, owrt_pebs) = ubi::install_named_data_volume("owrt", openwrt, 24, true)?;
    let (fac_id, fac_pebs) = ubi::install_named_data_volume("factory", factory, 26, true)?;
    let (rootfs_data_id, rootfs_data_pebs) = ubi::install_rootfs_data_volume()?;

    // Patch loader uEnv: chain vars + bootcmd only (keep stock mtdparts).
    dev.write_eraseblock(PEB5_OFFSET as u64, &plan.peb5)
        .map_err(|e| format!("Stage-1 PEB5 failed (loader untouched in PEB2): {e}"))?;
    dev.write_eraseblock(PEB2_OFFSET as u64, &plan.peb2)
        .map_err(|e| format!("Stage-1 PEB2 failed (PEB5 already written): {e}"))?;
    unsafe { libc::sync() };

    Ok(format!(
        "HG5382A3 stage-1 install done (OEM Linux still boots; ipg/factory untouched).\n  - removed unmounted OEM volumes: {:?}\n  - hg5382a3_uboot vol {} ({} PEBs, sha256 {})\n  - hg5382a3_mode/env/env_r vols {}/{}/{}\n  - owrt vol {} ({} PEBs, {} B FIT)\n  - factory vol {} ({} PEBs)\n  - rootfs_data vol {} ({} PEBs, embedded UBIFS)\n  - loader uEnv: bootcmd \"{}\" -> \"{}\" (mtdparts kept stock 164 MiB)\n  - loader PEB5/PEB2 written; backup {}\n  - next: reboot -> new U-Boot -> erase ipg+factory region -> write final loader",
        removed,
        pa.uboot_vol_id, pa.uboot_reserved_pebs, pa.uboot_sha256,
        pa.mode_vol_id, pa.env_vol_id, pa.env_r_vol_id,
        owrt_id, owrt_pebs, openwrt.len(),
        fac_id, fac_pebs,
        rootfs_data_id, rootfs_data_pebs,
        plan.old_bootcmd, plan.new_bootcmd,
        BACKUP_PATH,
    ))
}

pub fn write_mode_volume_value(val_le: u32) -> Result<(), String> {
    let names = ubi::PersistNames::hg5382a3();
    let (_, vols) = ubi::discover_ubi0()?;
    let v = vols.iter().find(|v| v.name == names.mode)
        .ok_or_else(|| format!("{} volume not found", names.mode))?;
    ubi::vol_update_and_verify_pub(v.vol_id, &names.mode, &val_le.to_le_bytes())?;
    Ok(())
}

pub fn boot_once_hg(do_reboot: bool) -> Result<String, String> {
    require_root()?;
    let names = ubi::PersistNames::hg5382a3();
    let (_, vols) = ubi::discover_ubi0()?;
    if !vols.iter().any(|v| v.name == names.uboot) || !vols.iter().any(|v| v.name == "owrt") {
        return Err(format!("{} or owrt volume missing; refusing one-shot trial", names.uboot));
    }
    write_mode_volume_value(0x4f4e_4345)?; // 4-byte LE value == 0x4f4e4345 (ONCE)
    let mut msg = "hg5382a3_mode set to ONCE (0x4f4e4345). On next boot: OEM U-Boot loads new U-Boot at 0x06000000, new U-Boot re-arms STOK and boots OpenWrt from 'owrt'. A power-cycle at any time returns to OEM Linux.".to_string();
    if do_reboot {
        msg.push_str("\nRebooting now...");
        unsafe { libc::sync(); }
        let _ = std::process::Command::new("/bin/busybox").arg("reboot").status();
    }
    Ok(msg)
}

pub fn activate_hg() -> Result<String, String> {
    require_root()?;
    // Verify uEnv bootcmd is run tewa_chain first, for safety.
    let all_mtd = mtd::discover_partitions().map_err(|e| e.to_string())?;
    let lp = mtd::find_loader_partition(&all_mtd)?;
    let dev = MtdDevice::open_readonly(lp).map_err(|e| e.to_string())?;
    let mut cur = vec![0u8; LOADER_SIZE];
    dev.read_exact_at(0, &mut cur).map_err(|e| e.to_string())?;
    let (_, env0, _) = uenv::inspect_loader(&cur)?;
    if env0.get_lossy(b"bootcmd").as_deref() != Some(uenv::HG_BOOTCMD) {
        return Err(format!("bootcmd is not '{}'; refusing to clear STOK guard", uenv::HG_BOOTCMD));
    }
    write_mode_volume_value(0)?;
    Ok("hg5382a3_mode set to 0 (0x00000000). On next reboot, hg5382a3_chain will load hg5382a3_uboot from image UBI volume at 0x06000000.".into())
}

/// Migrate an existing HG5382A3 install from legacy `tewa_*` persistent names to
/// the board-specific `hg5382a3_*` names now used by the U-Boot build
/// (CONFIG_BCM685XX_NAME_PREFIX="hg5382a3").
///
/// Steps (idempotent):
///  1. Rename UBI volumes tewa_uboot/mode/env/env_r -> hg5382a3_* (via UBI_IOCRNVOL).
///  2. Rewrite the redundant env volume content: rename env keys
///     tewa_boot_default/tewa_boot_once -> hg5382a3_*, bootcmd tewa_boot -> hg5382a3_boot.
///  3. Rewrite loader uEnv chain keys tewa_chain/go/chk/once -> hg5382a3_* and
///     bootcmd "run tewa_chain" -> "run hg5382a3_chain" (PEB 5 then PEB 2).
pub fn migrate_hg_names() -> Result<String, String> {
    require_root()?;
    let (_, vols) = ubi::discover_ubi0()?;
    let old = ubi::PersistNames::tewa();
    let new = ubi::PersistNames::hg5382a3();
    let mut log = String::new();

    let find = |n: &str| vols.iter().find(|v| v.name == n);
    // 1. Rename volumes.
    for (o, n) in [
        (&old.uboot, &new.uboot),
        (&old.mode, &new.mode),
        (&old.env, &new.env),
        (&old.env_r, &new.env_r),
    ] {
        if find(o).is_some() {
            if find(n).is_some() {
                return Err(format!("Both {o} and {n} exist; resolve manually first"));
            }
            let v = find(o).unwrap();
            ubi::rename_volume(v.vol_id, n)?;
            log.push_str(&format!("renamed UBI volume {o} (vol_id={}) -> {n}\n", v.vol_id));
        }
    }
    let (_, vols) = ubi::discover_ubi0()?;

    // 2. Patch redundant env volume(s) content.
    for (vn, vid) in [(&new.env, new.env.clone()), (&new.env_r, new.env_r.clone())] {
        let _ = vid;
        if let Some(v) = vols.iter().find(|v| v.name == *vn) {
            let data = ubi::read_volume(v.vol_id, 0x4000)?;
            if &data[0..4] != &[0, 0, 0, 0] || data.len() == 0x4000 {
                // Parse entries from offset 5, rename tewa_ keys/values.
                let payload = &data[5..];
                let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
                let mut cursor = 0usize;
                while cursor < payload.len() {
                    let rel_end = match payload[cursor..].iter().position(|&b| b == 0) {
                        Some(n) => n,
                        None => break,
                    };
                    if rel_end == 0 { break; }
                    let raw = &payload[cursor..cursor + rel_end];
                    if let Some(eq) = raw.iter().position(|&b| b == b'=') {
                        let k = &raw[..eq];
                        let val = &raw[eq + 1..];
                        let ks = String::from_utf8_lossy(k);
                        let vs = String::from_utf8_lossy(val);
                        let ks2 = ks.replace("tewa_boot_default", "hg5382a3_boot_default")
                                    .replace("tewa_boot_once", "hg5382a3_boot_once");
                        let vs2 = vs.replace("tewa_boot", "hg5382a3_boot");
                        out.push((ks2.into_bytes(), vs2.into_bytes()));
                    }
                    cursor += rel_end + 1;
                }
                // Re-encode with CRC.
                let mut buf = vec![0u8; 0x4000];
                buf[4] = data[4];
                let mut pos = 5usize;
                for (k, v) in &out {
                    if pos + k.len() + 1 + v.len() + 1 > buf.len() { break; }
                    buf[pos..pos + k.len()].copy_from_slice(k);
                    pos += k.len();
                    buf[pos] = b'='; pos += 1;
                    buf[pos..pos + v.len()].copy_from_slice(v);
                    pos += v.len();
                    buf[pos] = 0; pos += 1;
                }
                let crc = crate::hash::crc32(&buf[5..]);
                buf[0..4].copy_from_slice(&crc.to_le_bytes());
                ubi::vol_update_and_verify_pub(v.vol_id, vn, &buf)?;
                log.push_str(&format!("patched env volume {vn} (vol_id={})\n", v.vol_id));
            }
        }
    }

    // 3. Rewrite loader uEnv chain.
    let all_mtd = mtd::discover_partitions().map_err(|e| e.to_string())?;
    let lp = mtd::find_loader_partition(&all_mtd)?;
    if !lp.writeable() {
        return Err("loader MTD is read-only".into());
    }
    let dev = MtdDevice::open(lp).map_err(|e| e.to_string())?;
    let mut cur = vec![0u8; LOADER_SIZE];
    dev.read_exact_at(0, &mut cur).map_err(|e| e.to_string())?;
    let (_chk, env0, _) = uenv::inspect_loader(&cur)?;
    if env0.get(b"hg5382a3_chain").is_some() && env0.get_lossy(b"bootcmd").as_deref() == Some(uenv::HG_BOOTCMD) {
        log.push_str("loader uEnv already uses hg5382a3_* names\n");
        return Ok(log);
    }
    let plan = uenv::plan_rename_hg_names(&cur)?;
    dev.write_eraseblock(PEB5_OFFSET as u64, &plan.peb5).map_err(|e| format!("write PEB5 failed: {e}"))?;
    dev.write_eraseblock(PEB2_OFFSET as u64, &plan.peb2).map_err(|e| format!("write PEB2 failed: {e}"))?;
    unsafe { libc::sync() };
    log.push_str(&format!("loader uEnv rewritten: bootcmd \"{}\" -> \"{}\" (CRC 0x{:08x} -> 0x{:08x})\n",
        plan.old_bootcmd, plan.new_bootcmd, plan.old_copy0_crc, plan.new_crc));
    Ok(log)
}
pub fn uninstall() -> Result<SimpleReport, String> {
    require_root()?;
    let all_mtd = mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
    let loader_part = mtd::find_loader_partition(&all_mtd)?;
    if !loader_part.writeable() {
        return Err(format!(
            "{} is read-only (MTD_WRITEABLE is clear)",
            loader_part.path.display()
        ));
    }
    let dev = MtdDevice::open(loader_part)
        .map_err(|e| format!("Opening loader read-write failed: {e}"))?;
    verify_loader_geometry(&dev)?;

    let mut current = vec![0u8; LOADER_SIZE];
    dev.read_exact_at(0, &mut current)
        .map_err(|e| format!("Reading loader failed: {e}"))?;

    let plan = uenv::plan_uninstall(&current)?;
    dev.check_eraseblock_good(PEB5_OFFSET as u64)?;
    dev.check_eraseblock_good(PEB2_OFFSET as u64)?;

    write_backup_file(UNINSTALL_BACKUP_PATH, &current)?;

    dev.write_eraseblock(PEB5_OFFSET as u64, &plan.peb5)
        .map_err(|e| format!("Uninstall failed writing PEB 5: {e}"))?;
    dev.write_eraseblock(PEB2_OFFSET as u64, &plan.peb2)
        .map_err(|e| format!("Uninstall failed writing PEB 2: {e}"))?;

    unsafe { libc::sync() };

    Ok(SimpleReport {
        ok: true,
        message: format!(
            "Restored stock bootcmd=\"{}\" in loader PEB 5 then PEB 2 (readback verified, CRC 0x{:08x} -> 0x{:08x}). \
             Pre-uninstall backup saved at {UNINSTALL_BACKUP_PATH}.",
            plan.new_bootcmd, plan.old_copy0_crc, plan.new_crc
        ),
        old_uenv_crc: Some(format!("0x{:08x}", plan.old_copy0_crc)),
        new_uenv_crc: Some(format!("0x{:08x}", plan.new_crc)),
    })
}

pub fn rollback() -> Result<SimpleReport, String> {
    require_root()?;
    let backup = fs::read(BACKUP_PATH)
        .map_err(|e| format!("Reading pre-flash backup {BACKUP_PATH} failed: {e}"))?;
    let (peb5, peb2, check) = uenv::validate_backup_loader(&backup)?;

    let all_mtd = mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
    let loader_part = mtd::find_loader_partition(&all_mtd)?;
    if !loader_part.writeable() {
        return Err(format!(
            "{} is read-only (MTD_WRITEABLE is clear)",
            loader_part.path.display()
        ));
    }
    let dev = MtdDevice::open(loader_part)
        .map_err(|e| format!("Opening loader read-write failed: {e}"))?;
    verify_loader_geometry(&dev)?;
    dev.check_eraseblock_good(PEB5_OFFSET as u64)?;
    dev.check_eraseblock_good(PEB2_OFFSET as u64)?;

    dev.write_eraseblock(PEB5_OFFSET as u64, &peb5)
        .map_err(|e| format!("Rollback failed writing PEB 5: {e}"))?;
    dev.write_eraseblock(PEB2_OFFSET as u64, &peb2)
        .map_err(|e| format!("Rollback failed writing PEB 2: {e}"))?;

    unsafe { libc::sync() };

    Ok(SimpleReport {
        ok: true,
        message: format!(
            "Rolled back loader PEB 5 then PEB 2 from {BACKUP_PATH} (readback verified, restored CRC 0x{:08x}, bootcmd=\"{}\").",
            check.copy0_crc, check.bootcmd
        ),
        old_uenv_crc: None,
        new_uenv_crc: Some(format!("0x{:08x}", check.copy0_crc)),
    })
}
