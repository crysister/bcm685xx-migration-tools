// SPDX-License-Identifier: GPL-2.0-or-later

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::board::BoardProfile;
use crate::display::format_size;
use crate::hash;
use crate::image;
use crate::mtd::{self, MtdDevice};
use crate::ubi;
use crate::uenv::{self, LOADER_SIZE, PAGE_SIZE, PEB2_OFFSET, PEB5_OFFSET, PEB_SIZE};

pub const BACKUP_PATH: &str = "/tmp/bcm6856-loader-backup.bin";
pub const UNINSTALL_BACKUP_PATH: &str = "/tmp/bcm6856-loader-pre-uninstall-backup.bin";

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

pub fn backup_filename(board: BoardProfile) -> String {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("{}-loader-backup-{stamp}.bin", board.cli_id())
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
            "{target} does not match expected BCM68560 loader NAND geometry: \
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

pub fn check_system(board: BoardProfile) -> Result<String, String> {
    let mut out = String::new();
    let euid = unsafe { libc::geteuid() };
    out.push_str(&format!(
        "board: {} ({})\nkernel: {}\nuid: {euid}\n",
        board.display_name(),
        board.cli_id(),
        kernel_release().unwrap_or_else(|| "unknown".to_string())
    ));

    let all_mtd = mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
    let physical = mtd::physical_partitions(&all_mtd);
    let gluebi_count = all_mtd.len() - physical.len();
    out.push_str(&format!(
        "physical MTD partitions: {} (skipped {gluebi_count} gluebi)\n",
        physical.len()
    ));
    if mtd::fhdrv_board_present() {
        out.push_str(
            "fhdrv_kdrv_board: present (FiberHome kernel MTD write-lock active; auto-unlocked via 0x40085319 during flash)\n",
        );
    }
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
                                    "loader uEnv ({:?}, copy1@0x{:06x}): copy0=0x{:08x} copy1=0x{:08x} match={} active={} B (< {})\n",
                                    info.kind,
                                    info.uenv1_offset,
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

pub fn dry_run(board: BoardProfile, upload: Option<&[u8]>) -> Result<String, String> {
    let mut out = String::new();
    let mut uboot_pebs_note = None;

    if let Some(data) = upload {
        // A bootfs1 FIT (ATF + our U-Boot + fdt) is the direct-bootfs1 payload:
        // it goes into the existing `bootfs1` UBI volume and does NOT touch the
        // loader uEnv / `uboot` volume at all.
        if let Some(fit_sha) = image::detect_bootfs1_fit(data)? {
            out.push_str(&format!(
                "bootfs1 FIT: OK ({} B, sha256={fit_sha})\n",
                data.len()
            ));
            let (info, vols) = ubi::discover_ubi0()?;
            let bf = vols
                .iter()
                .find(|v| v.name == "bootfs1")
                .ok_or_else(|| "Refusing: UBI volume 'bootfs1' not found on ubi0".to_string())?;
            if bf.vol_id != HG_BOOTFS1_VOL_ID {
                return Err(format!(
                    "Refusing: 'bootfs1' is vol_id {} (expected {}); unexpected UBI layout",
                    bf.vol_id, HG_BOOTFS1_VOL_ID
                ));
            }
            let needed = (data.len() as u64).div_ceil(info.leb_size).max(1);
            if needed > bf.reserved_ebs {
                return Err(format!(
                    "bootfs1 FIT ({} B, {} LEBs) does not fit in bootfs1 ({} reserved PEBs)",
                    data.len(), needed, bf.reserved_ebs
                ));
            }
            if ubi::is_vol_mounted(bf.vol_id, &bf.name) {
                return Err("Refusing: 'bootfs1' is currently mounted".to_string());
            }
            out.push_str(&format!(
                "ubi0 plan: OK (bootfs1=vol {} needs {needed} of {} PEBs; direct-bootfs1 hides loader uEnv change)\n",
                bf.vol_id, bf.reserved_ebs
            ));
            out.push_str("note: direct-bootfs1 mode also creates uboot_mode/uboot_env/uboot_env_r and the factory volume; nothing else\n");
            out.push_str("dry-run complete: no flash or UBI changes were made\n");
            return Ok(out);
        }
        let img = image::validate_uboot_for_board(data, board)?;
        out.push_str(&format!(
            "image: OK ({}, text_base=0x{:08x}, sha256={}, banner=\"{}\", model={:?})\n",
            format_size(img.size as u64),
            img.text_base,
            img.sha256,
            img.banner,
            img.model
        ));
        uboot_pebs_note = Some(img.size);
    }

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
    let plan = uenv::plan_install_for_board(&current, board, false)?;
    out.push_str(&format!(
        "loader plan ({:?}, copy1@0x{:06x}): OK (copy0=0x{:08x} copy1=0x{:08x} -> new=0x{:08x}, active={} B < {})\n",
        plan.kind,
        plan.uenv1_offset,
        plan.old_copy0_crc,
        plan.old_copy1_crc,
        plan.new_crc,
        plan.new_active_bytes,
        uenv::UENV_MAX_ACTIVE_BYTES
    ));
    out.push_str(&format!(
        "bootcmd: \"{}\" -> \"{}\"\n",
        plan.old_bootcmd, plan.new_bootcmd
    ));
    out.push_str("sibling checks: SPL/MCB blocks preserved byte-for-byte\n");

    let (ubi_info, vols) = ubi::discover_ubi0()?;
    if let Some(len) = uboot_pebs_note {
        let pebs = ubi::uboot_reserved_pebs(len, ubi_info.leb_size)?;
        let extra = u64::from(!vols.iter().any(|v| v.name == ubi::VOL_NAME_MODE))
            + u64::from(!vols.iter().any(|v| v.name == ubi::VOL_NAME_ENV))
            + u64::from(!vols.iter().any(|v| v.name == ubi::VOL_NAME_ENV_R));
        let need = pebs + extra;
        let reclaimable_b: u64 = if board == BoardProfile::FiberhomeHg5382a3 {
            vols.iter()
                .filter(|v| {
                    ubi::HG_OEM_OS_VOLUMES
                        .iter()
                        .any(|&(n, id)| n == v.name && id == v.vol_id)
                        && !ubi::is_vol_mounted(v.vol_id, &v.name)
                })
                .map(|v| v.reserved_ebs)
                .sum()
        } else {
            0
        };
        if ubi_info.avail_eraseblocks + reclaimable_b < need {
            return Err(format!(
                "Insufficient free PEBs on ubi0: need {need}, available {} (+{reclaimable_b} reclaimable standby)",
                ubi_info.avail_eraseblocks
            ));
        }
        out.push_str(&format!(
            "ubi0 plan: OK (uboot={pebs} PEBs, total needed={need} PEBs, available={} PEBs, reclaimable standby={reclaimable_b} PEBs)\n",
            ubi_info.avail_eraseblocks
        ));
    } else {
        out.push_str(&format!(
            "ubi0: OK (leb={}, available={} PEBs)\n",
            format_size(ubi_info.leb_size),
            ubi_info.avail_eraseblocks
        ));
    }
    out.push_str("dry-run complete: no flash or UBI changes were made\n");
    Ok(out)
}

/// Standard migration for TEWA-1108V and FiberHome HG5382A3 (both CLI `--install` and Web UI):
/// installs custom PIE U-Boot (`uboot`), `uboot_mode`, `uboot_env`, `uboot_env_r` (vol_id >= 20),
/// then patches loader PEB 5 -> PEB 2 with unified `bcm_chain`.
/// On HG5382A3, if free PEBs are tight, automatically frees unmounted standby `rootfs2`/`felix2` first.
pub fn install_for_board(board: BoardProfile, upload: &[u8]) -> Result<InstallReport, String> {
    require_root()?;
    let img = image::validate_uboot_for_board(upload, board)?;

    let all_mtd = mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
    let _fh_unlock = mtd::FhMtdUnlockGuard::unlock_named(&all_mtd, &["loader", "image"])?;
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

    let plan = uenv::plan_install_for_board(&current, board, false)?;
    dev.check_eraseblock_good(PEB5_OFFSET as u64)?;
    dev.check_eraseblock_good(PEB2_OFFSET as u64)?;

    // On HG5382A3 OEM Linux, image is 164 MiB and may have very few free PEBs until
    // unmounted standby slot volumes (rootfs2/felix2) are freed.
    if board == BoardProfile::FiberhomeHg5382a3 {
        let (info, _) = ubi::discover_ubi0()?;
        let need = ubi::uboot_reserved_pebs(upload.len(), info.leb_size)? + 3;
        if info.avail_eraseblocks < need {
            let _ = ubi::remove_unmounted_hg_oem_os_volumes()?;
        }
    }

    // Phase A: install & SHA-256 verify UBI volumes FIRST before touching loader!
    let phase_a = ubi::install_phase_a_volumes_with_opts(
        upload,
        &plan.base_env,
        ubi::MODE_CUSTOM,
        "recovery",
    )?;

    let backup_sha256 = write_backup_file(BACKUP_PATH, &current)?;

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
        "Migration complete ({})! U-Boot {} ({}) installed to uboot (vol {}, {} PEBs, SHA-256 verified); \
         uboot_mode (vol {}), uboot_env (vol {}), uboot_env_r (vol {}); \
         loader PEB 5 then PEB 2 updated & 128 KiB readback verified (CRC 0x{:08x} -> 0x{:08x}). \
         Pre-flash backup saved at {BACKUP_PATH}.",
        board.display_name(),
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
    })
}

pub fn install(upload: &[u8]) -> Result<InstallReport, String> {
    install_for_board(BoardProfile::Tewa1108v, upload)
}

/// HG5382A3 Stage-1 safe install while running OEM Linux (keeps active `rootfs1`/`felix1`
/// and stock 164M `mtdparts`, frees only unmounted standby `rootfs2`/`felix2`, writes
/// `uboot` + `owrt` + `factory` + `rootfs_data`, and arms `TRY1` one-shot trial guard).
/// Direct-bootfs1 build (HG5382A3): `bootfs1` UBI volume id (static, 98 PEBs).
const HG_BOOTFS1_VOL_ID: i32 = 3;

/// Write a replacement `bootfs1` FIT into the existing static UBI volume `bootfs1`
/// (in place via UBI_IOCVOLUP; reserved PEBs unchanged) and verify by readback.
fn install_direct_bootfs1(fit: &[u8]) -> Result<String, String> {
    let (info, vols) = ubi::discover_ubi0()?;
    let bf = vols
        .iter()
        .find(|v| v.name == "bootfs1")
        .ok_or_else(|| "Refusing: UBI volume 'bootfs1' not found on ubi0".to_string())?;
    if bf.vol_id != HG_BOOTFS1_VOL_ID {
        return Err(format!(
            "Refusing: 'bootfs1' is vol_id {} (expected {}); unexpected UBI layout",
            bf.vol_id, HG_BOOTFS1_VOL_ID
        ));
    }
    let needed = (fit.len() as u64).div_ceil(info.leb_size).max(1);
    if needed > bf.reserved_ebs {
        return Err(format!(
            "bootfs1 FIT ({} B, {} LEBs) does not fit in bootfs1 ({} reserved PEBs)",
            fit.len(), needed, bf.reserved_ebs
        ));
    }
    if ubi::is_vol_mounted(bf.vol_id, &bf.name) {
        return Err("Refusing: 'bootfs1' is currently mounted".to_string());
    }
    ubi::remove_ubiblock_if_present(bf.vol_id)?;
    let sha = ubi::update_existing_vol_and_verify(0, bf.vol_id, &bf.name, fit)?;
    Ok(sha)
}

pub fn install_hg_stage1(
    uboot: &[u8],
    openwrt: Option<&[u8]>,
    factory: &[u8],
    trial_once: bool,
) -> Result<String, String> {
    require_root()?;

    // ── direct-bootfs1 mode: the <uboot> argument is a bootfs1 FIT (ATF + U-Boot + fdt)
    if let Some(fit_sha) = image::detect_bootfs1_fit(uboot)? {
        if factory.len() != 65536 {
            return Err(format!(
                "Invalid factory.bin size ({} bytes; expected 65536 bytes)",
                factory.len()
            ));
        }
        let all_mtd = mtd::discover_partitions()
            .map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
        let _fh_unlock = mtd::FhMtdUnlockGuard::unlock_named(&all_mtd, &["image"])?;
        let bootfs_sha = install_direct_bootfs1(uboot)?;
        // Free the unmounted standby volumes so the factory volume fits in the old 164M UBI.
        let removed = ubi::remove_unmounted_hg_oem_os_volumes()?;
        let (fac_id, fac_sha) =
            ubi::install_named_data_volume(ubi::VOL_NAME_FACTORY, ubi::VOL_ID_FACTORY, factory, true)?;
        // No `uboot` volume (our U-Boot IS bootfs1), but we do want the persistent
        // preference volumes so the Web UI "default boot target" / "boot_once" buttons can
        // actually save.  boot_default=recovery => a plain reboot lands in the U-Boot Web UI.
        // Seed the fresh env with the defaults only; ethaddr is applied from the
        // factory volume by U-Boot at runtime.
        let stock_env = uenv::UEnv {
            env_size: uenv::UENV_ENV_SIZE as u32,
            crc: 0,
            entries: Vec::new(),
        };
        let (mode_id, env_id, env_r_id) =
            ubi::ensure_persist_vols_direct(&stock_env, "recovery")?;
        // NOTE: the loader uEnv is left untouched (the stock 164M mtdparts is still correct
        // until the Web "安全重建 UBI" one-click expansion runs).
        unsafe { libc::sync() };
        return Ok(format!(
            "HG5382A3 direct-bootfs1 Stage-1 complete!\n  \
             bootfs1: vol {HG_BOOTFS1_VOL_ID} ({} B FIT, sha256={fit_sha}, readback={bootfs_sha})\n  \
             removed standby OEM vols: {:?}\n  factory: vol {fac_id} (static, 64 KiB, sha256={fac_sha})\n  \
             uboot_mode: vol {mode_id} (0x{:08x})\n  \
             uboot_env: vol {env_id}, uboot_env_r: vol {env_r_id} (boot_default=recovery)\n  \
             loader uEnv: unchanged (stock 164M)\n  \
             note: openwrt.itb is NOT written in this step (the UBI rebuild below wipes the owrt volume anyway)\n\
             Next: reboot -> direct U-Boot Web Recovery ->\n\
               UBI 管理 -> 安全重建 UBI (one click: frees stock volumes + expands 164M -> 253M)\n\
               -> upload openwrt.itb -> boot OpenWrt\n",
            uboot.len(),
            removed,
            ubi::MODE_CUSTOM
        ));
    }

    let img = image::validate_uboot_for_board(uboot, BoardProfile::FiberhomeHg5382a3)?;
    let openwrt = openwrt.ok_or_else(|| {
        "--install-hg-stage1 with a plain u-boot.bin requires --openwrt <sysupgrade.itb> (only the bootfs1-FIT / direct mode can omit it)".to_string()
    })?;
    if factory.len() != 65536 {
        return Err(format!(
            "Invalid factory.bin size ({} bytes; expected 65536 bytes)",
            factory.len()
        ));
    }

    let all_mtd = mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
    let _fh_unlock = mtd::FhMtdUnlockGuard::unlock_named(&all_mtd, &["loader", "image"])?;
    let loader_part = mtd::find_loader_partition(&all_mtd)?;
    if !loader_part.writeable() {
        return Err(format!("{} is read-only", loader_part.path.display()));
    }
    let dev = MtdDevice::open(loader_part)
        .map_err(|e| format!("Opening loader read-write failed: {e}"))?;
    verify_loader_geometry(&dev)?;
    dev.check_eraseblock_good(PEB5_OFFSET as u64)?;
    dev.check_eraseblock_good(PEB2_OFFSET as u64)?;

    let mut current = vec![0u8; LOADER_SIZE];
    dev.read_exact_at(0, &mut current)
        .map_err(|e| format!("Reading loader failed: {e}"))?;
    let plan = uenv::plan_install_for_board(&current, BoardProfile::FiberhomeHg5382a3, false)?;

    // Check required PEBs counting ONLY currently unmounted standby OEM volumes (never mounted rootfs1/felix1!).
    {
        let (info, vols) = ubi::discover_ubi0()?;
        for req in ["metadata1", "metadata2", "bootfs1"] {
            if !vols.iter().any(|v| v.name == req) {
                return Err(format!("Refusing: core FLD volume '{req}' is missing from ubi0"));
            }
        }
        let reclaimable: u64 = vols
            .iter()
            .filter(|v| {
                ubi::HG_OEM_OS_VOLUMES
                    .iter()
                    .any(|&(n, id)| n == v.name && id == v.vol_id)
                    && !ubi::is_vol_mounted(v.vol_id, &v.name)
            })
            .map(|v| v.reserved_ebs)
            .sum();
        let need = ubi::uboot_reserved_pebs(uboot.len(), info.leb_size)?
            + (openwrt.len() as u64).div_ceil(info.leb_size)
            + 3 // mode, env, env_r
            + 1 // factory
            + 10; // min rootfs_data (8) + Fastmap reserve (2)
        if info.avail_eraseblocks + reclaimable < need {
            return Err(format!(
                "Insufficient UBI PEBs for Stage 1: need >= {need}, have {} free + {reclaimable} unmounted standby",
                info.avail_eraseblocks
            ));
        }
    }

    let removed = ubi::remove_unmounted_hg_oem_os_volumes()?;
    let mode_cookie = if trial_once {
        ubi::MODE_TRIAL_ONCE
    } else {
        ubi::MODE_CUSTOM
    };
    let phase_a = ubi::install_phase_a_volumes_with_opts(
        uboot,
        &plan.base_env,
        mode_cookie,
        "openwrt",
    )?;
    let (owrt_id, owrt_sha) =
        ubi::install_named_data_volume(ubi::VOL_NAME_OWRT, ubi::VOL_ID_OWRT, openwrt, false)?;
    let (fac_id, fac_sha) =
        ubi::install_named_data_volume(ubi::VOL_NAME_FACTORY, ubi::VOL_ID_FACTORY, factory, true)?;
    let (data_id, data_pebs) = ubi::install_empty_rootfs_data_volume()?;

    // Save pre-flash backup RIGHT BEFORE Phase B (only after Phase A succeeds 100%).
    let backup_sha = write_backup_file(BACKUP_PATH, &current)?;
    dev.write_eraseblock(PEB5_OFFSET as u64, &plan.peb5)
        .map_err(|e| format!("Phase B failed writing PEB 5: {e}. PEB 2 untouched. Backup: {BACKUP_PATH}"))?;
    dev.write_eraseblock(PEB2_OFFSET as u64, &plan.peb2)
        .map_err(|e| format!("Phase B failed writing PEB 2: {e}. Rollback from {BACKUP_PATH}"))?;
    unsafe { libc::sync() };

    Ok(format!(
        "HG5382A3 Stage-1 complete!\n  removed standby: {:?}\n  uboot: vol {} ({}, sha256={})\n  \
         owrt: vol {} (dynamic, {} B, sha256={})\n  factory: vol {} (static, 64 KiB, sha256={})\n  \
         rootfs_data: vol {} (empty dynamic, {} PEBs, 2 PEBs reserved for Fastmap)\n  \
         uboot_mode: {} (0x{:08x})\n  loader uEnv CRC: 0x{:08x} -> 0x{:08x} (backup {BACKUP_PATH}, sha256={backup_sha})\n",
        removed,
        phase_a.uboot_vol_id,
        img.banner,
        phase_a.uboot_sha256,
        owrt_id,
        openwrt.len(),
        owrt_sha,
        fac_id,
        fac_sha,
        data_id,
        data_pebs,
        if trial_once { "TRY1 (one-shot trial -> re-arms STOK on boot)" } else { "custom (0)" },
        mode_cookie,
        plan.old_copy0_crc,
        plan.new_crc,
    ))
}

/// HG5382A3 full 253 MiB clean rebuild (for running from initramfs / OpenWrt where stock
/// volumes are unmounted): erases `ipg` & raw `factory` MTDs, removes `rootfs1/2` + `felix1/2`,
/// installs unified volumes (`uboot`, `uboot_mode=0`, `uboot_env/r`, dynamic `owrt`, static `factory`,
/// empty dynamic `rootfs_data`), and writes 3-part 253M `mtdparts` into loader PEB 5 -> PEB 2.
pub fn install_hg_full(uboot: &[u8], openwrt: Option<&[u8]>, factory: &[u8]) -> Result<String, String> {
    require_root()?;

    // ── direct-bootfs1 mode: <uboot> is a bootfs1 FIT (ATL + U-Boot + fdt)
    if let Some(fit_sha) = image::detect_bootfs1_fit(uboot)? {
        if factory.len() != 65536 {
            return Err(format!(
                "Invalid factory.bin size ({} bytes; expected 65536 bytes)",
                factory.len()
            ));
        }
        let all_mtd = mtd::discover_partitions()
            .map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
        let _fh_unlock = mtd::FhMtdUnlockGuard::unlock_named(
            &all_mtd,
            &["loader", "image", "ipg", "factory"],
        )?;
        let loader_part = mtd::find_loader_partition(&all_mtd)?;
        if !loader_part.writeable() {
            return Err(format!("{} is read-only", loader_part.path.display()));
        }
        let dev = MtdDevice::open(loader_part)
            .map_err(|e| format!("Opening loader read-write failed: {e}"))?;
        verify_loader_geometry(&dev)?;
        dev.check_eraseblock_good(PEB5_OFFSET as u64)?;
        dev.check_eraseblock_good(PEB2_OFFSET as u64)?;

        let mut current = vec![0u8; LOADER_SIZE];
        dev.read_exact_at(0, &mut current)
            .map_err(|e| format!("Reading loader failed: {e}"))?;
        let plan = uenv::plan_install_direct(&current)?;

        // 1. write the bootfs1 FIT (atomic in-place UBI volume update)
        let bootfs_sha = install_direct_bootfs1(uboot)?;

        // 2. erase ipg+factory so `image` can grow to 253 MiB
        if ubi::discover_ubi(1).is_ok() {
            ubi::detach_ubi_device(1)?;
        }
        let mut erased_mtds = Vec::new();
        for mtd_name in ["ipg", "factory"] {
            if let Ok(part) = mtd::find_named_physical(&all_mtd, mtd_name) {
                let mdev = MtdDevice::open(part)
                    .map_err(|e| format!("Opening MTD '{mtd_name}' failed: {e}"))?;
                let count = mdev
                    .erase_all()
                    .map_err(|e| format!("Erasing MTD '{mtd_name}' failed: {e}"))?;
                erased_mtds.push(format!("{mtd_name}({count} PEBs)"));
            }
        }

        // 3. remove stock OS volumes, create owrt (optional) / factory / rootfs_data
        let removed = ubi::remove_all_hg_oem_os_volumes()?;
        let owrt_info = match openwrt {
            Some(owrt) => {
                let (id, sha) = ubi::install_named_data_volume(
                    ubi::VOL_NAME_OWRT, ubi::VOL_ID_OWRT, owrt, false)?;
                Some((id, sha, owrt.len()))
            }
            None => None,
        };
        let (fac_id, fac_sha) =
            ubi::install_named_data_volume(ubi::VOL_NAME_FACTORY, ubi::VOL_ID_FACTORY, factory, true)?;
        let (data_id, data_pebs) = ubi::install_empty_rootfs_data_volume()?;

        // 3b. persistent preference volumes (no `uboot` volume in direct builds)
        let (mode_id, env_id, env_r_id) =
            ubi::ensure_persist_vols_direct(&plan.base_env, "recovery")?;

        // 4. loader uEnv: expanded 253 MiB mtdparts (PEB 5 -> PEB 2, atomic)
        let backup_sha = write_backup_file(BACKUP_PATH, &current)?;
        dev.write_eraseblock(PEB5_OFFSET as u64, &plan.peb5)
            .map_err(|e| format!("Phase B failed writing PEB 5: {e}. PEB 2 untouched. Backup: {BACKUP_PATH}"))?;
        dev.write_eraseblock(PEB2_OFFSET as u64, &plan.peb2)
            .map_err(|e| format!("Phase B failed writing PEB 2: {e}. Rollback from {BACKUP_PATH}"))?;
        unsafe { libc::sync() };

        let owrt_line = match &owrt_info {
            Some((id, sha, len)) => format!("owrt: vol {id} (dynamic, {len} B, sha256={sha})"),
            None => "owrt: not written (upload openwrt.itb from the Web UI)".to_string(),
        };
        return Ok(format!(
            "HG5382A3 direct-bootfs1 253 MiB full install complete!\n  \
             bootfs1: vol {HG_BOOTFS1_VOL_ID} ({} B FIT, sha256={fit_sha}, readback={bootfs_sha})\n  \
             erased MTDs: {:?}\n  removed OEM vols: {:?}\n  \
             {owrt_line}\n  \
             factory: vol {fac_id} (static, 64 KiB, sha256={fac_sha})\n  \
             rootfs_data: vol {data_id} (empty dynamic, {} PEBs)\n  \
             uboot_mode: vol {mode_id} (0x{:08x}), uboot_env: vol {env_id}, uboot_env_r: vol {env_r_id}\n  \
             loader mtdparts: 253 MiB 3-part (loader+image+rsvd, CRC 0x{:08x} -> 0x{:08x}, backup {BACKUP_PATH}, sha256={backup_sha})\n  \
             NO uboot volume (direct bootfs1 build: our U-Boot is bootfs1).\n",
            uboot.len(),
            erased_mtds,
            removed,
            data_pebs,
            ubi::MODE_CUSTOM,
            plan.old_copy0_crc,
            plan.new_crc,
        ));
    }

    let img = image::validate_uboot_for_board(uboot, BoardProfile::FiberhomeHg5382a3)?;
    let openwrt = openwrt.ok_or_else(|| {
        "--install-hg-full with a plain u-boot.bin requires --openwrt <sysupgrade.itb> (only the bootfs1-FIT / direct mode can omit it)".to_string()
    })?;
    if factory.len() != 65536 {
        return Err(format!(
            "Invalid factory.bin size ({} bytes; expected 65536 bytes)",
            factory.len()
        ));
    }

    let all_mtd = mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
    let _fh_unlock =
        mtd::FhMtdUnlockGuard::unlock_named(&all_mtd, &["loader", "image", "ipg", "factory"])?;
    let loader_part = mtd::find_loader_partition(&all_mtd)?;
    if !loader_part.writeable() {
        return Err(format!("{} is read-only", loader_part.path.display()));
    }
    let dev = MtdDevice::open(loader_part)
        .map_err(|e| format!("Opening loader read-write failed: {e}"))?;
    verify_loader_geometry(&dev)?;
    dev.check_eraseblock_good(PEB5_OFFSET as u64)?;
    dev.check_eraseblock_good(PEB2_OFFSET as u64)?;

    let mut current = vec![0u8; LOADER_SIZE];
    dev.read_exact_at(0, &mut current)
        .map_err(|e| format!("Reading loader failed: {e}"))?;
    let plan = uenv::plan_install_for_board(&current, BoardProfile::FiberhomeHg5382a3, true)?;

    // Detach secondary ubi1 (ipg) if attached, then erase ipg and raw factory MTDs so 253 MiB image absorbs them.
    if ubi::discover_ubi(1).is_ok() {
        ubi::detach_ubi_device(1)?;
    }
    let mut erased_mtds = Vec::new();
    for mtd_name in ["ipg", "factory"] {
        if let Ok(part) = mtd::find_named_physical(&all_mtd, mtd_name) {
            let mdev = MtdDevice::open(part)
                .map_err(|e| format!("Opening MTD '{mtd_name}' failed: {e}"))?;
            let count = mdev
                .erase_all()
                .map_err(|e| format!("Erasing MTD '{mtd_name}' failed: {e}"))?;
            erased_mtds.push(format!("{mtd_name}({count} PEBs)"));
        }
    }

    let removed = ubi::remove_all_hg_oem_os_volumes()?;
    let phase_a = ubi::install_phase_a_volumes_with_opts(
        uboot,
        &plan.base_env,
        ubi::MODE_CUSTOM,
        "openwrt",
    )?;
    let (owrt_id, owrt_sha) =
        ubi::install_named_data_volume(ubi::VOL_NAME_OWRT, ubi::VOL_ID_OWRT, openwrt, false)?;
    let (fac_id, fac_sha) =
        ubi::install_named_data_volume(ubi::VOL_NAME_FACTORY, ubi::VOL_ID_FACTORY, factory, true)?;
    let (data_id, data_pebs) = ubi::install_empty_rootfs_data_volume()?;

    let backup_sha = write_backup_file(BACKUP_PATH, &current)?;
    dev.write_eraseblock(PEB5_OFFSET as u64, &plan.peb5)
        .map_err(|e| format!("Phase B failed writing PEB 5: {e}. PEB 2 untouched. Backup: {BACKUP_PATH}"))?;
    dev.write_eraseblock(PEB2_OFFSET as u64, &plan.peb2)
        .map_err(|e| format!("Phase B failed writing PEB 2: {e}. Rollback from {BACKUP_PATH}"))?;
    unsafe { libc::sync() };

    Ok(format!(
        "HG5382A3 253 MiB full install complete!\n  erased MTDs: {:?}\n  removed OEM vols: {:?}\n  \
         uboot: vol {} ({}, sha256={})\n  owrt: vol {} (dynamic, {} B, sha256={})\n  \
         factory: vol {} (static, 64 KiB, sha256={})\n  \
         rootfs_data: vol {} (empty dynamic, {} PEBs; preinit expands on next boot)\n  \
         loader mtdparts: 253 MiB 3-part (CRC 0x{:08x} -> 0x{:08x}, backup {BACKUP_PATH}, sha256={backup_sha})\n",
        erased_mtds,
        removed,
        phase_a.uboot_vol_id,
        img.banner,
        phase_a.uboot_sha256,
        owrt_id,
        openwrt.len(),
        owrt_sha,
        fac_id,
        fac_sha,
        data_id,
        data_pebs,
        plan.old_copy0_crc,
        plan.new_crc,
    ))
}

/// Offline helper: generate a 2 MiB HG5382A3 loader patched with unified `bcm_chain`
/// and the 3-partition 253 MiB `mtdparts`.
pub fn gen_final_hg_loader(in_path: &Path, out_path: &Path) -> Result<String, String> {
    let raw = fs::read(in_path)
        .map_err(|e| format!("Reading {} failed: {e}", in_path.display()))?;
    let plan = uenv::plan_install_for_board(&raw, BoardProfile::FiberhomeHg5382a3, true)?;
    let mut out = raw;
    out[PEB5_OFFSET..PEB5_OFFSET + PEB_SIZE].copy_from_slice(&plan.peb5);
    out[PEB2_OFFSET..PEB2_OFFSET + PEB_SIZE].copy_from_slice(&plan.peb2);
    fs::write(out_path, &out)
        .map_err(|e| format!("Writing {} failed: {e}", out_path.display()))?;
    Ok(format!(
        "Generated expanded 253 MiB HG5382A3 loader at {} (uEnv CRC 0x{:08x} -> 0x{:08x}, sha256={})",
        out_path.display(),
        plan.old_copy0_crc,
        plan.new_crc,
        hash::sha256_hex(&out)
    ))
}

pub fn uninstall() -> Result<SimpleReport, String> {
    require_root()?;
    let all_mtd = mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
    let _fh_unlock = mtd::FhMtdUnlockGuard::unlock_named(&all_mtd, &["loader"])?;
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
    let _fh_unlock = mtd::FhMtdUnlockGuard::unlock_named(&all_mtd, &["loader"])?;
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
