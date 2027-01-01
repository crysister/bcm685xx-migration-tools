// SPDX-License-Identifier: GPL-2.0-or-later

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::hash::{self, Sha256};
use crate::uenv::{self, UEnv};

pub const UBI_DEV_INDEX: u32 = 0;
pub const UBI_DEV_PATH: &str = "/dev/ubi0";
pub const UBI_SYSFS_DIR: &str = "/sys/class/ubi/ubi0";

pub const MIN_CUSTOM_VOL_ID: i32 = 20;
pub const MIN_STAGING_VOL_ID: i32 = 25;
pub const MAX_VOL_ID: i32 = 127;

pub const VOL_ID_UBOOT: i32 = 20;
pub const VOL_ID_MODE: i32 = 21;
pub const VOL_ID_ENV: i32 = 22;
pub const VOL_ID_ENV_R: i32 = 23;
pub const VOL_ID_OWRT: i32 = 24;
pub const VOL_ID_ROOTFS_DATA: i32 = 25;
pub const VOL_ID_FACTORY: i32 = 26;

pub const VOL_NAME_UBOOT: &str = "uboot";
pub const VOL_NAME_UBOOT_NEW: &str = "uboot.new";
pub const VOL_NAME_UBOOT_OLD: &str = "uboot.old";
pub const VOL_NAME_MODE: &str = "uboot_mode";
pub const VOL_NAME_ENV: &str = "uboot_env";
pub const VOL_NAME_ENV_R: &str = "uboot_env_r";
pub const VOL_NAME_OWRT: &str = "owrt";
pub const VOL_NAME_ROOTFS_DATA: &str = "rootfs_data";
pub const VOL_NAME_FACTORY: &str = "factory";

// Unified 4-byte LE boot mode cookies in `uboot_mode`
pub const MODE_CUSTOM: u32 = 0x0000_0000;
pub const MODE_STOCK_PERM: u32 = 0x5354_4f4b; // "STOK"
pub const MODE_TRIAL_ONCE: u32 = 0x5452_5931; // "TRY1"

// Backwards-compatible aliases
pub const VOL_ID_TEWA_UBOOT: i32 = VOL_ID_UBOOT;
pub const VOL_ID_TEWA_MODE: i32 = VOL_ID_MODE;
pub const VOL_ID_TEWA_ENV: i32 = VOL_ID_ENV;
pub const VOL_ID_TEWA_ENV_R: i32 = VOL_ID_ENV_R;
pub const VOL_NAME_TEWA_UBOOT: &str = VOL_NAME_UBOOT;
pub const VOL_NAME_TEWA_UBOOT_NEW: &str = VOL_NAME_UBOOT_NEW;
pub const VOL_NAME_TEWA_UBOOT_OLD: &str = VOL_NAME_UBOOT_OLD;
pub const VOL_NAME_TEWA_MODE: &str = VOL_NAME_MODE;
pub const VOL_NAME_TEWA_ENV: &str = VOL_NAME_ENV;
pub const VOL_NAME_TEWA_ENV_R: &str = VOL_NAME_ENV_R;

/// FiberHome HG5382A3 OEM OS volumes (FLD boot chain metadata1/2 & bootfs1/2 are NEVER touched).
pub const HG_OEM_OS_VOLUMES: &[(&str, i32)] = &[
    ("rootfs1", 4),
    ("rootfs2", 6),
    ("felix1", 7),
    ("felix2", 8),
];

pub const STOCK_BACKUP_VOL_NAMES: &[&str] = &["bob", "data", "rootfs1", "rootfs2", "frwk2", "felix1"];
pub const RESERVED_STOCK_VOL_NAMES: &[&str] = &[
    "apps",
    "metadata1",
    "metadata2",
    "bootfs1",
    "rootfs1",
    "bootfs2",
    "rootfs2",
    "data",
    "bob",
    "frwk1",
    "frwk2",
    "felix1",
    "felix2",
];

const UBI_MAX_VOLUME_NAME: usize = 127;
const UBI_MAX_RNVOL: usize = 32;
const UBI_DYNAMIC_VOLUME: i8 = 3;
const UBI_STATIC_VOLUME: i8 = 4;

const IOC_NRBITS: u64 = 8;
const IOC_TYPEBITS: u64 = 8;
const IOC_SIZEBITS: u64 = 14;
const IOC_NRSHIFT: u64 = 0;
const IOC_TYPESHIFT: u64 = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: u64 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u64 = IOC_SIZESHIFT + IOC_SIZEBITS;
const IOC_WRITE: u64 = 1;

const UBI_IOC_MAGIC: u64 = b'o' as u64;
const UBI_VOL_IOC_MAGIC: u64 = b'O' as u64;

fn iow(magic: u64, nr: u64, size: usize) -> libc::Ioctl {
    ((IOC_WRITE << IOC_DIRSHIFT)
        | (magic << IOC_TYPESHIFT)
        | (nr << IOC_NRSHIFT)
        | ((size as u64) << IOC_SIZESHIFT)) as libc::Ioctl
}

const UBI_IOCMKVOL_SIZE: usize = std::mem::size_of::<UbiMkvolReq>();
const UBI_IOCRNVOL_SIZE: usize = std::mem::size_of::<UbiRnvolReq>();

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct UbiMkvolReq {
    vol_id: i32,
    alignment: i32,
    bytes: i64,
    vol_type: i8,
    flags: u8,
    name_len: i16,
    padding2: [i8; 4],
    name: [u8; UBI_MAX_VOLUME_NAME + 1],
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct UbiRnvolEnt {
    vol_id: i32,
    name_len: i16,
    padding2: [i8; 2],
    name: [u8; UBI_MAX_VOLUME_NAME + 1],
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct UbiRnvolReq {
    count: i32,
    padding1: [i8; 12],
    ents: [UbiRnvolEnt; UBI_MAX_RNVOL],
}

impl Default for UbiMkvolReq {
    fn default() -> Self {
        Self {
            vol_id: 0,
            alignment: 1,
            bytes: 0,
            vol_type: UBI_DYNAMIC_VOLUME,
            flags: 0,
            name_len: 0,
            padding2: [0; 4],
            name: [0; UBI_MAX_VOLUME_NAME + 1],
        }
    }
}

impl Default for UbiRnvolEnt {
    fn default() -> Self {
        Self {
            vol_id: 0,
            name_len: 0,
            padding2: [0; 2],
            name: [0; UBI_MAX_VOLUME_NAME + 1],
        }
    }
}

impl Default for UbiRnvolReq {
    fn default() -> Self {
        Self {
            count: 0,
            padding1: [0; 12],
            ents: [UbiRnvolEnt::default(); UBI_MAX_RNVOL],
        }
    }
}

#[derive(Debug, Clone)]
pub struct UbiInfo {
    pub leb_size: u64,
    pub avail_eraseblocks: u64,
    pub total_eraseblocks: u64,
    pub bad_peb_count: u64,
    pub mtd_num: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct UbiVolume {
    pub vol_id: i32,
    pub name: String,
    pub vol_type: String,
    pub data_bytes: u64,
    pub reserved_ebs: u64,
    pub path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct UbiDeviceInfo {
    pub dev_index: u32,
    pub dev_path: PathBuf,
    pub info: UbiInfo,
    pub volumes: Vec<UbiVolume>,
}

pub const G3000T_RECOMMENDED_UBI_VOLS: &[&str] = &[
    "sc_ft_data",
    "settings",
    "filestruct_cfe.bin",
    "filestruct_full.bin",
    "sc_app_data",
];

impl UbiVolume {
    pub fn is_recommended_backup(&self) -> bool {
        STOCK_BACKUP_VOL_NAMES.contains(&self.name.as_str())
    }

    pub fn is_recommended_g3000t_backup(&self) -> bool {
        G3000T_RECOMMENDED_UBI_VOLS.contains(&self.name.as_str())
    }
}

#[derive(Debug, Clone)]
pub struct PhaseAResult {
    pub uboot_vol_id: i32,
    pub uboot_reserved_pebs: u64,
    pub uboot_sha256: String,
    pub mode_vol_id: i32,
    pub env_vol_id: i32,
    pub env_r_vol_id: i32,
    pub env_seeded: bool,
}

fn read_sysfs_u64(dir: &Path, name: &str) -> io::Result<u64> {
    let text = fs::read_to_string(dir.join(name))?;
    text.trim()
        .parse::<u64>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{name}: {e}")))
}

fn read_sysfs_string(dir: &Path, name: &str) -> io::Result<String> {
    let text = fs::read_to_string(dir.join(name))?;
    Ok(text.trim().to_string())
}

/// Read the UBI device logical eraseblock size from sysfs.
///
/// Linux `drivers/mtd/ubi/build.c` exports `ubi->leb_size` under the attribute
/// name `eraseblock_size` (`/sys/class/ubi/ubiN/eraseblock_size`), NOT `leb_size`.
fn read_sysfs_leb_size(base: &Path, dev_index: u32) -> Result<u64, String> {
    match read_sysfs_u64(base, "eraseblock_size") {
        Ok(v) => Ok(v),
        Err(e) if e.kind() == io::ErrorKind::NotFound => read_sysfs_u64(base, "leb_size")
            .map_err(|_| format!("Reading ubi{dev_index} eraseblock_size failed: {e}")),
        Err(e) => Err(format!("Reading ubi{dev_index} eraseblock_size failed: {e}")),
    }
}

fn parse_sysfs_dev_num(text: &str) -> Result<(u32, u32), String> {
    let (maj_s, min_s) = text
        .trim()
        .split_once(':')
        .ok_or_else(|| format!("Invalid sysfs dev number \"{}\" (expected major:minor)", text.trim()))?;
    let major = maj_s
        .trim()
        .parse::<u32>()
        .map_err(|e| format!("Invalid major number \"{maj_s}\": {e}"))?;
    let minor = min_s
        .trim()
        .parse::<u32>()
        .map_err(|e| format!("Invalid minor number \"{min_s}\": {e}"))?;
    Ok((major, minor))
}

/// Ensure a UBI character device node (e.g. `/dev/ubi0` or `/dev/ubi0_20`) exists.
/// Stock Broadcom Linux 4.19 firmwares often use a static `/dev` without automatic
/// `devtmpfs`/`mdev` hotplug for newly created UBI volumes, so fall back to `mknod`
/// using the kernel-published `<major>:<minor>` in `/sys/class/ubi/.../dev`.
fn ensure_ubi_char_node(dev_path: &Path, sysfs_dir: &Path) -> Result<(), String> {
    if dev_path.exists() {
        return Ok(());
    }
    let dev_str = read_sysfs_string(sysfs_dir, "dev").map_err(|e| {
        format!(
            "Reading {} failed while creating {}: {e}",
            sysfs_dir.join("dev").display(),
            dev_path.display()
        )
    })?;
    let (major, minor) = parse_sysfs_dev_num(&dev_str)?;
    let c_path = CString::new(dev_path.as_os_str().as_bytes())
        .map_err(|_| format!("Invalid device path {}", dev_path.display()))?;
    let dev_t = libc::makedev(major, minor);
    let rc = unsafe { libc::mknod(c_path.as_ptr(), libc::S_IFCHR | 0o600, dev_t) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EEXIST) {
            return Err(format!(
                "mknod {} ({major}:{minor}) failed: {err}",
                dev_path.display()
            ));
        }
    }
    Ok(())
}

/// Ensure `/dev/ubi{dev_index}_{vol_id}` exists (falling back to `mknod` from sysfs `dev`).
pub fn ensure_vol_node(dev_index: u32, vol_id: i32) -> Result<PathBuf, String> {
    let path = PathBuf::from(format!("/dev/ubi{dev_index}_{vol_id}"));
    let sysfs_dir = PathBuf::from(format!("/sys/class/ubi/ubi{dev_index}_{vol_id}"));
    if !path.exists() {
        ensure_ubi_char_node(&path, &sysfs_dir)?;
    }
    Ok(path)
}

fn discover_ubi_in(sysfs_root: &Path, dev_index: u32) -> Result<(UbiInfo, Vec<UbiVolume>), String> {
    let base = sysfs_root.join(format!("ubi{dev_index}"));
    if !base.exists() {
        return Err(format!(
            "{} not found; is ubi{dev_index} attached?",
            base.display()
        ));
    }
    let leb_size = read_sysfs_leb_size(&base, dev_index)?;
    let avail_eraseblocks = read_sysfs_u64(&base, "avail_eraseblocks")
        .map_err(|e| format!("Reading ubi{dev_index} avail_eraseblocks failed: {e}"))?;
    let total_eraseblocks = read_sysfs_u64(&base, "total_eraseblocks")
        .map_err(|e| format!("Reading ubi{dev_index} total_eraseblocks failed: {e}"))?;
    let bad_peb_count = read_sysfs_u64(&base, "bad_peb_count").unwrap_or(0);
    let mtd_num = read_sysfs_u64(&base, "mtd_num").ok().map(|v| v as u32);

    let prefix = format!("ubi{dev_index}_");
    let mut volumes = Vec::new();
    let entries = fs::read_dir(sysfs_root)
        .map_err(|e| format!("Reading {} failed: {e}", sysfs_root.display()))?;
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(fname_str) = fname.to_str() else {
            continue;
        };
        let Some(suffix) = fname_str.strip_prefix(&prefix) else {
            continue;
        };
        let Ok(vol_id) = suffix.parse::<i32>() else {
            continue;
        };
        let dir = entry.path();
        let Ok(name) = read_sysfs_string(&dir, "name") else {
            continue;
        };
        let vol_type = read_sysfs_string(&dir, "type").unwrap_or_else(|_| "unknown".to_string());
        let data_bytes = read_sysfs_u64(&dir, "data_bytes").unwrap_or(0);
        let reserved_ebs = read_sysfs_u64(&dir, "reserved_ebs").unwrap_or(0);
        volumes.push(UbiVolume {
            vol_id,
            name,
            vol_type,
            data_bytes,
            reserved_ebs,
            path: PathBuf::from(format!("/dev/ubi{dev_index}_{vol_id}")),
        });
    }
    volumes.sort_by_key(|v| v.vol_id);

    Ok((
        UbiInfo {
            leb_size,
            avail_eraseblocks,
            total_eraseblocks,
            bad_peb_count,
            mtd_num,
        },
        volumes,
    ))
}

pub fn discover_ubi(dev_index: u32) -> Result<(UbiInfo, Vec<UbiVolume>), String> {
    discover_ubi_in(Path::new("/sys/class/ubi"), dev_index)
}

pub fn discover_ubi0() -> Result<(UbiInfo, Vec<UbiVolume>), String> {
    discover_ubi(UBI_DEV_INDEX)
}

/// Discover all attached UBI devices (`/sys/class/ubi/ubi0`..`ubiN`) and their volumes.
pub fn discover_all_ubi() -> Result<Vec<UbiDeviceInfo>, String> {
    let entries = match fs::read_dir("/sys/class/ubi") {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("Reading /sys/class/ubi failed: {e}")),
    };
    let mut indices = Vec::new();
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(s) = fname.to_str() else {
            continue;
        };
        let Some(rest) = s.strip_prefix("ubi") else {
            continue;
        };
        if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(idx) = rest.parse::<u32>() {
            indices.push(idx);
        }
    }
    indices.sort_unstable();
    indices.dedup();

    let mut out = Vec::new();
    for dev_index in indices {
        if let Ok((info, volumes)) = discover_ubi(dev_index) {
            out.push(UbiDeviceInfo {
                dev_index,
                dev_path: PathBuf::from(format!("/dev/ubi{dev_index}")),
                info,
                volumes,
            });
        }
    }
    Ok(out)
}

/// Check if any volume on `ubi{dev_index}` (including `ubiblock` or `gluebi` mounts) is currently mounted.
pub fn is_ubi_device_mounted(dev_index: u32) -> bool {
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return false;
    };
    let prefix1 = format!("ubi{dev_index}_");
    let prefix2 = format!("ubi{dev_index}:");
    let prefix3 = format!("/dev/ubi{dev_index}_");
    let prefix4 = format!("/dev/ubiblock{dev_index}_");
    mounts.lines().any(|line| {
        let src = line.split_whitespace().next().unwrap_or("");
        src.starts_with(&prefix1)
            || src.starts_with(&prefix2)
            || src.starts_with(&prefix3)
            || src.starts_with(&prefix4)
    })
}

/// Detach an attached UBI device `ubi{dev_index}` via `/dev/ubi_ctrl` (`UBI_IOCDET`).
pub fn detach_ubi_device(dev_index: u32) -> Result<(), String> {
    if is_ubi_device_mounted(dev_index) {
        return Err(format!(
            "Refusing to detach ubi{dev_index}: one or more volumes are currently mounted"
        ));
    }
    let ctrl = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/ubi_ctrl")
        .map_err(|e| format!("Opening /dev/ubi_ctrl failed: {e}"))?;
    let ubi_num = dev_index as i32;
    let cmd = iow(UBI_IOC_MAGIC, 65, std::mem::size_of::<i32>());
    let rc = unsafe { libc::ioctl(ctrl.as_raw_fd(), cmd, &ubi_num) };
    if rc < 0 {
        return Err(format!(
            "UBI_IOCDET (ubi{dev_index}) failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Update an already-existing volume `/dev/ubi{dev_index}_{vol_id}` atomically via `UBI_IOCVOLUP`
/// and readback SHA-256 verify it. Used for Sony G3000T `cferam1`/`cferam2` (`vol_id=10`) when attached.
pub fn update_existing_vol_and_verify(
    dev_index: u32,
    vol_id: i32,
    name: &str,
    data: &[u8],
) -> Result<String, String> {
    let path = PathBuf::from(format!("/dev/ubi{dev_index}_{vol_id}"));
    let sysfs_dir = PathBuf::from(format!("/sys/class/ubi/ubi{dev_index}_{vol_id}"));
    if !path.exists() {
        ensure_ubi_char_node(&path, &sysfs_dir)?;
    }
    if !path.exists() {
        return Err(format!("UBI volume node {} does not exist", path.display()));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|e| format!("Opening {} failed: {e}", path.display()))?;
    let update_len = data.len() as i64;
    let cmd = iow(UBI_VOL_IOC_MAGIC, 0, std::mem::size_of::<i64>());
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), cmd, &update_len) };
    if rc < 0 {
        return Err(format!(
            "UBI_IOCVOLUP ({name}, ubi{dev_index}_{vol_id}, len={update_len}) failed: {}",
            io::Error::last_os_error()
        ));
    }
    file.write_all(data)
        .map_err(|e| format!("Writing UBI volume {name} failed: {e}"))?;
    file.flush()
        .map_err(|e| format!("Flushing UBI volume {name} failed: {e}"))?;
    drop(file);

    let expected_sha = hash::sha256_hex(data);
    let actual_sha = sha256_volume(&path, data.len() as u64)
        .map_err(|e| format!("Readback SHA-256 on {} failed: {e}", path.display()))?;
    if actual_sha != expected_sha {
        return Err(format!(
            "UBI volume {name} (ubi{dev_index}_{vol_id}) readback SHA-256 mismatch: expected {expected_sha}, got {actual_sha}"
        ));
    }
    Ok(actual_sha)
}

pub fn assert_safe_vol_id(vol_id: i32, context: &str) -> Result<(), String> {
    if !(MIN_CUSTOM_VOL_ID..=MAX_VOL_ID).contains(&vol_id) {
        return Err(format!(
            "Refusing {context} on vol_id {vol_id}: custom volumes MUST use vol_id >= {MIN_CUSTOM_VOL_ID} (never touch stock 0..18)"
        ));
    }
    Ok(())
}

pub fn assert_safe_vol_name(name: &str) -> Result<(), String> {
    if RESERVED_STOCK_VOL_NAMES.contains(&name) {
        return Err(format!(
            "Refusing to modify reserved stock UBI volume \"{name}\""
        ));
    }
    if name.is_empty() || name.len() > UBI_MAX_VOLUME_NAME {
        return Err(format!("Invalid UBI volume name \"{name}\""));
    }
    Ok(())
}

pub fn uboot_reserved_pebs(image_len: usize, leb_size: u64) -> Result<u64, String> {
    if leb_size == 0 {
        return Err("Invalid UBI LEB size (0)".to_string());
    }
    let needed = (image_len as u64).div_ceil(leb_size);
    Ok(needed.max(10))
}

pub fn choose_free_vol_id(existing: &[UbiVolume], preferred: i32, min_id: i32) -> Result<i32, String> {
    if (min_id..=MAX_VOL_ID).contains(&preferred)
        && !existing.iter().any(|v| v.vol_id == preferred)
    {
        return Ok(preferred);
    }
    for id in min_id..=MAX_VOL_ID {
        if !existing.iter().any(|v| v.vol_id == id) {
            return Ok(id);
        }
    }
    Err(format!(
        "No free UBI volume IDs available in {min_id}..={MAX_VOL_ID}"
    ))
}

fn fill_name(dst: &mut [u8; UBI_MAX_VOLUME_NAME + 1], name: &str) -> Result<i16, String> {
    assert_safe_vol_name(name)?;
    dst.fill(0);
    dst[..name.len()].copy_from_slice(name.as_bytes());
    Ok(name.len() as i16)
}

fn open_ubi_ctrl() -> Result<File, String> {
    let dev_path = Path::new(UBI_DEV_PATH);
    if !dev_path.exists() {
        ensure_ubi_char_node(dev_path, Path::new(UBI_SYSFS_DIR))?;
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(UBI_DEV_PATH)
        .map_err(|e| format!("Opening {UBI_DEV_PATH} failed: {e}"))
}

fn mkvol(ctrl: &File, vol_id: i32, bytes: i64, static_vol: bool, name: &str) -> Result<(), String> {
    assert_safe_vol_id(vol_id, "UBI_IOCMKVOL")?;
    let mut req = UbiMkvolReq {
        vol_id,
        alignment: 1,
        bytes,
        vol_type: if static_vol {
            UBI_STATIC_VOLUME
        } else {
            UBI_DYNAMIC_VOLUME
        },
        flags: 0,
        ..Default::default()
    };
    req.name_len = fill_name(&mut req.name, name)?;
    let cmd = iow(UBI_IOC_MAGIC, 0, UBI_IOCMKVOL_SIZE);
    let rc = unsafe { libc::ioctl(ctrl.as_raw_fd(), cmd, &req) };
    if rc < 0 {
        return Err(format!(
            "UBI_IOCMKVOL ({name}, vol_id={vol_id}, bytes={bytes}) failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn rmvol(ctrl: &File, vol_id: i32, name: &str) -> Result<(), String> {
    assert_safe_vol_id(vol_id, "UBI_IOCRMVOL")?;
    assert_safe_vol_name(name)?;
    let cmd = iow(UBI_IOC_MAGIC, 1, std::mem::size_of::<i32>());
    let rc = unsafe { libc::ioctl(ctrl.as_raw_fd(), cmd, &vol_id) };
    if rc < 0 {
        return Err(format!(
            "UBI_IOCRMVOL ({name}, vol_id={vol_id}) failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn rnvol(ctrl: &File, renames: &[(i32, &str)]) -> Result<(), String> {
    if renames.is_empty() || renames.len() > UBI_MAX_RNVOL {
        return Err("Invalid UBI_IOCRNVOL entry count".to_string());
    }
    let mut req = UbiRnvolReq {
        count: renames.len() as i32,
        ..Default::default()
    };
    for (idx, &(vol_id, new_name)) in renames.iter().enumerate() {
        assert_safe_vol_id(vol_id, "UBI_IOCRNVOL")?;
        req.ents[idx].vol_id = vol_id;
        req.ents[idx].name_len = fill_name(&mut req.ents[idx].name, new_name)?;
    }
    let cmd = iow(UBI_IOC_MAGIC, 3, UBI_IOCRNVOL_SIZE);
    let rc = unsafe { libc::ioctl(ctrl.as_raw_fd(), cmd, &req) };
    if rc < 0 {
        return Err(format!(
            "UBI_IOCRNVOL failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn wait_for_vol_node(vol_id: i32) -> Result<PathBuf, String> {
    let path = PathBuf::from(format!("/dev/ubi0_{vol_id}"));
    let sysfs_dir = PathBuf::from(format!("/sys/class/ubi/ubi0_{vol_id}"));
    let hotplug_deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < hotplug_deadline {
        if path.exists() {
            return Ok(path);
        }
        thread::sleep(Duration::from_millis(50));
    }
    if !path.exists() && sysfs_dir.join("dev").exists() {
        ensure_ubi_char_node(&path, &sysfs_dir)?;
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if path.exists() {
            return Ok(path);
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(format!(
        "Timed out waiting for {} to appear after UBI_IOCMKVOL",
        path.display()
    ))
}

fn vol_update_and_verify(vol_id: i32, name: &str, data: &[u8]) -> Result<String, String> {
    assert_safe_vol_id(vol_id, "UBI_IOCVOLUP")?;
    assert_safe_vol_name(name)?;
    let path = wait_for_vol_node(vol_id)?;
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|e| format!("Opening {} failed: {e}", path.display()))?;

    let update_len = data.len() as i64;
    let cmd = iow(UBI_VOL_IOC_MAGIC, 0, std::mem::size_of::<i64>());
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), cmd, &update_len) };
    if rc < 0 {
        return Err(format!(
            "UBI_IOCVOLUP ({name}, vol_id={vol_id}, len={update_len}) failed: {}",
            io::Error::last_os_error()
        ));
    }
    file.write_all(data)
        .map_err(|e| format!("Writing UBI volume {name} failed: {e}"))?;
    file.flush()
        .map_err(|e| format!("Flushing UBI volume {name} failed: {e}"))?;
    drop(file);

    let expected_sha = hash::sha256_hex(data);
    let actual_sha = sha256_volume(&path, data.len() as u64)
        .map_err(|e| format!("Readback SHA-256 on {} failed: {e}", path.display()))?;
    if actual_sha != expected_sha {
        return Err(format!(
            "UBI volume {name} (vol_id={vol_id}) readback SHA-256 mismatch: expected {expected_sha}, got {actual_sha}"
        ));
    }
    Ok(actual_sha)
}

pub fn sha256_volume(path: &Path, length: u64) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut done = 0u64;
    while done < length {
        let want = (length - done).min(buf.len() as u64) as usize;
        let count = file.read(&mut buf[..want])?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "UBI volume read ended early",
            ));
        }
        hasher.update(&buf[..count]);
        done += count as u64;
    }
    Ok(hash::hex_lower(&hasher.finalize()))
}

fn io_none(magic: u64, nr: u64) -> libc::Ioctl {
    ((magic << IOC_TYPESHIFT) | (nr << IOC_NRSHIFT)) as libc::Ioctl
}

const UBI_IOCVOLRMBLK_NR: u64 = 8;

/// Detach an active `ubiblock` device on `/dev/ubi0_<vol_id>` using kernel ioctl
/// `UBI_IOCVOLRMBLK` (`_IO('O', 8)`), with zero external binary dependency.
/// Returns `Ok(true)` if removed or not present, `Ok(false)` if the kernel reports `EBUSY`
/// (volume is mounted/in-use), or `Err(...)` on any other error.
fn try_remove_ubiblock_if_present(vol_id: i32) -> Result<bool, String> {
    let blk = PathBuf::from(format!("/dev/ubiblock0_{vol_id}"));
    if !blk.exists() {
        return Ok(true);
    }
    let vol_path = ensure_vol_node(UBI_DEV_INDEX, vol_id)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&vol_path)
        .map_err(|e| format!("Opening {} for UBI_IOCVOLRMBLK failed: {e}", vol_path.display()))?;
    let cmd = io_none(UBI_VOL_IOC_MAGIC, UBI_IOCVOLRMBLK_NR);
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), cmd) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(true);
        }
        if err.raw_os_error() == Some(libc::EBUSY) {
            return Ok(false);
        }
        return Err(format!(
            "UBI_IOCVOLRMBLK on ubi0_{vol_id} failed: {err}"
        ));
    }
    Ok(true)
}

pub fn remove_ubiblock_if_present(vol_id: i32) -> Result<(), String> {
    if !try_remove_ubiblock_if_present(vol_id)? {
        return Err(format!(
            "UBI_IOCVOLRMBLK on ubi0_{vol_id} failed: Device or resource busy"
        ));
    }
    Ok(())
}

pub fn is_vol_mounted(vol_id: i32, name: &str) -> bool {
    if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
        let n1 = format!("ubi0:{name}");
        let n2 = format!("ubi0_{vol_id}");
        let n3 = format!("/dev/ubi0_{vol_id}");
        let n4 = format!("/dev/ubiblock0_{vol_id}");
        if mounts.lines().any(|line| {
            let src = line.split_whitespace().next().unwrap_or("");
            src == n1 || src == n2 || src == n3 || src == n4
        }) {
            return true;
        }
    }
    // Broadcom OEM Linux 4.19 often reports rootfs as `/dev/root` in /proc/mounts, hiding
    // `/dev/ubiblock0_4`. Compare root's `st_dev` against `/dev/ubiblock0_{vol_id}`'s `st_rdev`.
    let blk = format!("/dev/ubiblock0_{vol_id}");
    if let (Ok(root_meta), Ok(blk_meta)) = (fs::metadata("/"), fs::metadata(&blk))
        && blk_meta.rdev() != 0
        && root_meta.dev() == blk_meta.rdev()
    {
        return true;
    }
    if let Ok(cmdline) = fs::read_to_string("/proc/cmdline") {
        let root_blk = format!("root=/dev/ubiblock0_{vol_id}");
        if cmdline.split_whitespace().any(|tok| tok == root_blk) {
            return true;
        }
    }
    false
}

fn rmvol_hg_oem_os(ctrl: &File, vol_id: i32, name: &str) -> Result<bool, String> {
    if !HG_OEM_OS_VOLUMES
        .iter()
        .any(|&(n, id)| n == name && id == vol_id)
    {
        return Err(format!(
            "Refusing to remove {name} (vol_id={vol_id}): not a known HG5382A3 OEM OS volume"
        ));
    }
    let cmd = iow(UBI_IOC_MAGIC, 1, std::mem::size_of::<i32>());
    let rc = unsafe { libc::ioctl(ctrl.as_raw_fd(), cmd, &vol_id) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EBUSY) {
            return Ok(false);
        }
        return Err(format!(
            "UBI_IOCRMVOL ({name}, vol_id={vol_id}) failed: {err}"
        ));
    }
    Ok(true)
}

/// Remove unmounted HG5382A3 OEM OS volumes (e.g. standby slot `rootfs2`/`felix2`),
/// keeping the FLD boot chain (`metadata1/2`, `bootfs1/2`) and any mounted/busy volumes intact.
pub fn remove_unmounted_hg_oem_os_volumes() -> Result<Vec<String>, String> {
    let ctrl = open_ubi_ctrl()?;
    let mut removed = Vec::new();
    for &(name, id) in HG_OEM_OS_VOLUMES {
        let (_, vols) = discover_ubi0()?;
        let Some(v) = vols.iter().find(|v| v.name == name && v.vol_id == id).cloned() else {
            continue;
        };
        if is_vol_mounted(v.vol_id, &v.name) {
            continue;
        }
        if !try_remove_ubiblock_if_present(v.vol_id)? {
            continue;
        }
        if !rmvol_hg_oem_os(&ctrl, v.vol_id, &v.name)? {
            continue;
        }
        removed.push(format!("{name}(vol_id={})", v.vol_id));
    }
    Ok(removed)
}

/// Remove all HG5382A3 OEM OS volumes (`rootfs1/2`, `felix1/2`), failing if any is mounted.
pub fn remove_all_hg_oem_os_volumes() -> Result<Vec<String>, String> {
    let ctrl = open_ubi_ctrl()?;
    let mut removed = Vec::new();
    for &(name, id) in HG_OEM_OS_VOLUMES {
        let (_, vols) = discover_ubi0()?;
        let Some(v) = vols.iter().find(|v| v.name == name && v.vol_id == id).cloned() else {
            continue;
        };
        if is_vol_mounted(v.vol_id, &v.name) {
            return Err(format!(
                "Cannot remove mounted OEM volume '{name}' (vol_id={}); use --install-hg-stage1 while running OEM Linux",
                v.vol_id
            ));
        }
        remove_ubiblock_if_present(v.vol_id)?;
        if !rmvol_hg_oem_os(&ctrl, v.vol_id, &v.name)? {
            return Err(format!(
                "Cannot remove busy OEM volume '{name}' (vol_id={}); use --install-hg-stage1 while running OEM Linux",
                v.vol_id
            ));
        }
        removed.push(format!("{name}(vol_id={})", v.vol_id));
    }
    Ok(removed)
}

/// Write a 4-byte LE boot mode cookie into `uboot_mode` (or legacy `tewa_mode`/`hg5382a3_mode`).
pub fn write_mode_cookie(cookie: u32) -> Result<(String, i32), String> {
    let (_, vols) = discover_ubi0()?;
    let target = vols
        .iter()
        .find(|v| v.name == VOL_NAME_MODE)
        .or_else(|| vols.iter().find(|v| v.name == "tewa_mode"))
        .or_else(|| vols.iter().find(|v| v.name == "hg5382a3_mode"))
        .ok_or_else(|| "No uboot_mode / tewa_mode / hg5382a3_mode volume found on ubi0".to_string())?;
    assert_safe_vol_id(target.vol_id, &target.name)?;
    vol_update_and_verify(target.vol_id, &target.name, &cookie.to_le_bytes())?;
    Ok((target.name.clone(), target.vol_id))
}

/// Install or replace a named custom volume (`owrt` dynamic or `factory` static) at `vol_id >= 20`.
pub fn install_named_data_volume(
    name: &str,
    preferred_id: i32,
    data: &[u8],
    static_vol: bool,
) -> Result<(i32, String), String> {
    assert_safe_vol_name(name)?;
    let (info, vols) = discover_ubi0()?;
    let leb = info.leb_size;
    let ctrl = open_ubi_ctrl()?;

    let existing = vols.iter().find(|v| v.name == name).cloned();
    if let Some(ref ex) = existing {
        assert_safe_vol_id(ex.vol_id, name)?;
        if is_vol_mounted(ex.vol_id, name) {
            return Err(format!("Cannot replace mounted volume '{name}'"));
        }
        remove_ubiblock_if_present(ex.vol_id)?;
        rmvol(&ctrl, ex.vol_id, name)?;
    }

    let (info, vols) = discover_ubi0()?;
    let need_pebs = (data.len() as u64).div_ceil(leb).max(1);
    if info.avail_eraseblocks < need_pebs {
        return Err(format!(
            "Not enough free UBI PEBs for '{name}': need {need_pebs}, available {}",
            info.avail_eraseblocks
        ));
    }
    let vol_id = choose_free_vol_id(&vols, preferred_id, MIN_CUSTOM_VOL_ID)?;
    mkvol(&ctrl, vol_id, (need_pebs * leb) as i64, static_vol, name)?;
    let sha = vol_update_and_verify(vol_id, name, data)?;
    Ok((vol_id, sha))
}

/// Direct-bootfs1 helper: make sure `uboot_mode`, `uboot_env`, `uboot_env_r`
/// exist (dynamic, 1 LEB each) and hold the given initial contents.
///
/// The direct-bootfs1 U-Boot has no `uboot` volume (it *is* bootfs1), but it
/// still reads/writes its persistent preferences (`boot_default`, `boot_once`,
/// `httpd_dhcp`, ...) from `uboot_env`/`uboot_env_r`; without them the Web UI
/// "default boot target" / "boot_once" buttons silently have nowhere to save.
///
/// Returns (mode_id, env_id, env_r_id).
pub fn ensure_persist_vols_direct(
    stock_env: &UEnv,
    boot_default: &str,
) -> Result<(i32, i32, i32), String> {
    let (info, mut volumes) = discover_ubi0()?;
    let leb = info.leb_size;
    let ctrl = open_ubi_ctrl()?;

    let mut created = 0u64;
    for target in [VOL_NAME_MODE, VOL_NAME_ENV, VOL_NAME_ENV_R] {
        if !volumes.iter().any(|v| v.name == target) {
            created += 1;
        }
    }
    if info.avail_eraseblocks < created {
        return Err(format!(
            "Not enough free UBI PEBs for the persistence volumes: need {created}, available {}",
            info.avail_eraseblocks
        ));
    }

    let mode_id = match volumes.iter().find(|v| v.name == VOL_NAME_MODE).cloned() {
        Some(v) => {
            assert_safe_vol_id(v.vol_id, VOL_NAME_MODE)?;
            v.vol_id
        }
        None => {
            let id = choose_free_vol_id(&volumes, VOL_ID_MODE, MIN_CUSTOM_VOL_ID)?;
            mkvol(&ctrl, id, leb as i64, false, VOL_NAME_MODE)?;
            let (_, vols) = discover_ubi0()?;
            volumes = vols;
            id
        }
    };
    vol_update_and_verify(mode_id, VOL_NAME_MODE, &MODE_CUSTOM.to_le_bytes())?;

    let env_id = match volumes.iter().find(|v| v.name == VOL_NAME_ENV).cloned() {
        Some(v) => {
            assert_safe_vol_id(v.vol_id, VOL_NAME_ENV)?;
            v.vol_id
        }
        None => {
            let id = choose_free_vol_id(&volumes, VOL_ID_ENV, MIN_CUSTOM_VOL_ID)?;
            mkvol(&ctrl, id, leb as i64, false, VOL_NAME_ENV)?;
            let (_, vols) = discover_ubi0()?;
            volumes = vols;
            id
        }
    };
    let env_blob = uenv::encode_redundant_env(stock_env, boot_default, 1)?;
    vol_update_and_verify(env_id, VOL_NAME_ENV, &env_blob)?;

    let env_r_id = match volumes.iter().find(|v| v.name == VOL_NAME_ENV_R).cloned() {
        Some(v) => {
            assert_safe_vol_id(v.vol_id, VOL_NAME_ENV_R)?;
            v.vol_id
        }
        None => {
            let id = choose_free_vol_id(&volumes, VOL_ID_ENV_R, MIN_CUSTOM_VOL_ID)?;
            mkvol(&ctrl, id, leb as i64, false, VOL_NAME_ENV_R)?;
            id
        }
    };
    let env_r_blob = uenv::encode_redundant_env(stock_env, boot_default, 0)?;
    vol_update_and_verify(env_r_id, VOL_NAME_ENV_R, &env_r_blob)?;

    Ok((mode_id, env_id, env_r_id))
}

/// Create an empty dynamic `rootfs_data` volume (zero binary blobs!) using remaining
/// space while reserving 2 PEBs for Linux `CONFIG_MTD_UBI_FASTMAP`.
pub fn install_empty_rootfs_data_volume() -> Result<(i32, u64), String> {
    let (info, vols) = discover_ubi0()?;
    if let Some(ex) = vols.iter().find(|v| v.name == VOL_NAME_ROOTFS_DATA) {
        return Ok((ex.vol_id, ex.reserved_ebs));
    }
    let pebs = info.avail_eraseblocks.saturating_sub(2);
    if pebs < 8 {
        return Err(format!(
            "Not enough free PEBs for rootfs_data: {pebs} available after 2-PEB Fastmap reserve (need >= 8)"
        ));
    }
    let ctrl = open_ubi_ctrl()?;
    let vol_id = choose_free_vol_id(&vols, VOL_ID_ROOTFS_DATA, MIN_CUSTOM_VOL_ID)?;
    mkvol(
        &ctrl,
        vol_id,
        (pebs * info.leb_size) as i64,
        false,
        VOL_NAME_ROOTFS_DATA,
    )?;
    Ok((vol_id, pebs))
}

pub fn install_phase_a_volumes_with_opts(
    uboot_data: &[u8],
    stock_env: &UEnv,
    initial_mode: u32,
    boot_default: &str,
) -> Result<PhaseAResult, String> {
    let (info, mut volumes) = discover_ubi0()?;
    let leb = info.leb_size;
    let ctrl = open_ubi_ctrl()?;

    // Clean up any stale staging/old volumes only if strictly vol_id >= 20.
    for stale_name in [VOL_NAME_UBOOT_NEW, VOL_NAME_UBOOT_OLD] {
        if let Some(stale) = volumes.iter().find(|v| v.name == stale_name).cloned() {
            assert_safe_vol_id(stale.vol_id, "cleanup stale volume")?;
            rmvol(&ctrl, stale.vol_id, stale_name)?;
            volumes.retain(|v| v.vol_id != stale.vol_id);
        }
    }

    for target in [VOL_NAME_UBOOT, VOL_NAME_MODE, VOL_NAME_ENV, VOL_NAME_ENV_R] {
        if let Some(v) = volumes.iter().find(|v| v.name == target) {
            assert_safe_vol_id(v.vol_id, target)?;
        }
    }

    let (info, volumes) = discover_ubi0()?;
    let uboot_pebs = uboot_reserved_pebs(uboot_data.len(), leb)?;
    let existing_mode = volumes.iter().find(|v| v.name == VOL_NAME_MODE).cloned();
    let existing_env = volumes.iter().find(|v| v.name == VOL_NAME_ENV).cloned();
    let existing_env_r = volumes.iter().find(|v| v.name == VOL_NAME_ENV_R).cloned();
    let existing_uboot = volumes.iter().find(|v| v.name == VOL_NAME_UBOOT).cloned();

    let need_pebs = uboot_pebs
        + u64::from(existing_mode.is_none())
        + u64::from(existing_env.is_none())
        + u64::from(existing_env_r.is_none());
    if info.avail_eraseblocks < need_pebs {
        return Err(format!(
            "Not enough free UBI PEBs on ubi0: need {need_pebs} PEBs, available {} PEBs",
            info.avail_eraseblocks
        ));
    }

    // 1. Atomic staging install of static `uboot`.
    let staging_id = if existing_uboot.is_some() {
        choose_free_vol_id(&volumes, MIN_STAGING_VOL_ID, MIN_STAGING_VOL_ID)?
    } else {
        choose_free_vol_id(&volumes, VOL_ID_UBOOT, MIN_CUSTOM_VOL_ID)?
    };
    let uboot_bytes = (uboot_pebs * leb) as i64;
    mkvol(&ctrl, staging_id, uboot_bytes, true, VOL_NAME_UBOOT_NEW)?;

    let uboot_sha256 = match vol_update_and_verify(staging_id, VOL_NAME_UBOOT_NEW, uboot_data) {
        Ok(sha) => sha,
        Err(err) => {
            let _ = rmvol(&ctrl, staging_id, VOL_NAME_UBOOT_NEW);
            return Err(err);
        }
    };

    let rename_res = if let Some(old) = existing_uboot {
        rnvol(
            &ctrl,
            &[(old.vol_id, VOL_NAME_UBOOT_OLD), (staging_id, VOL_NAME_UBOOT)],
        )
        .and_then(|()| rmvol(&ctrl, old.vol_id, VOL_NAME_UBOOT_OLD))
    } else {
        rnvol(&ctrl, &[(staging_id, VOL_NAME_UBOOT)])
    };
    if let Err(err) = rename_res {
        let _ = rmvol(&ctrl, staging_id, VOL_NAME_UBOOT_NEW);
        return Err(err);
    }

    let (_, volumes) = discover_ubi0()?;

    // 2. Ensure `uboot_mode` (vol_id=21, dynamic, 1 LEB).
    let mode_vol_id = if let Some(existing) = existing_mode {
        assert_safe_vol_id(existing.vol_id, VOL_NAME_MODE)?;
        if existing.vol_type != "dynamic" {
            return Err(format!(
                "Existing uboot_mode (vol_id={}) is not dynamic ({})",
                existing.vol_id, existing.vol_type
            ));
        }
        existing.vol_id
    } else {
        let id = choose_free_vol_id(&volumes, VOL_ID_MODE, MIN_CUSTOM_VOL_ID)?;
        mkvol(&ctrl, id, leb as i64, false, VOL_NAME_MODE)?;
        id
    };
    vol_update_and_verify(mode_vol_id, VOL_NAME_MODE, &initial_mode.to_le_bytes())?;

    let (_, volumes) = discover_ubi0()?;

    // 3. Ensure `uboot_env` (vol_id=22) and `uboot_env_r` (vol_id=23), dynamic, 1 LEB each.
    let mut env_seeded = false;
    let env_vol_id = if let Some(existing) = existing_env {
        assert_safe_vol_id(existing.vol_id, VOL_NAME_ENV)?;
        existing.vol_id
    } else {
        let id = choose_free_vol_id(&volumes, VOL_ID_ENV, MIN_CUSTOM_VOL_ID)?;
        mkvol(&ctrl, id, leb as i64, false, VOL_NAME_ENV)?;
        let blob = uenv::encode_redundant_env(stock_env, boot_default, 1)?;
        vol_update_and_verify(id, VOL_NAME_ENV, &blob)?;
        env_seeded = true;
        id
    };

    let (_, volumes) = discover_ubi0()?;
    let env_r_vol_id = if let Some(existing) = existing_env_r {
        assert_safe_vol_id(existing.vol_id, VOL_NAME_ENV_R)?;
        existing.vol_id
    } else {
        let id = choose_free_vol_id(&volumes, VOL_ID_ENV_R, MIN_CUSTOM_VOL_ID)?;
        mkvol(&ctrl, id, leb as i64, false, VOL_NAME_ENV_R)?;
        let blob = uenv::encode_redundant_env(stock_env, boot_default, 0)?;
        vol_update_and_verify(id, VOL_NAME_ENV_R, &blob)?;
        env_seeded = true;
        id
    };

    Ok(PhaseAResult {
        uboot_vol_id: staging_id,
        uboot_reserved_pebs: uboot_pebs,
        uboot_sha256,
        mode_vol_id,
        env_vol_id,
        env_r_vol_id,
        env_seeded,
    })
}

pub fn install_phase_a_volumes(uboot_data: &[u8], stock_env: &UEnv) -> Result<PhaseAResult, String> {
    install_phase_a_volumes_with_opts(uboot_data, stock_env, MODE_CUSTOM, "recovery")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_numbers_match_linux_ubi_user_h() {
        assert_eq!(UBI_IOCMKVOL_SIZE, 152);
        assert_eq!(UBI_IOCRNVOL_SIZE, 4368);
        assert_eq!(iow(UBI_IOC_MAGIC, 0, UBI_IOCMKVOL_SIZE), 0x4098_6f00);
        assert_eq!(iow(UBI_IOC_MAGIC, 1, 4), 0x4004_6f01);
        assert_eq!(iow(UBI_IOC_MAGIC, 3, UBI_IOCRNVOL_SIZE), 0x5110_6f03);
        assert_eq!(iow(UBI_VOL_IOC_MAGIC, 0, 8), 0x4008_4f00);
    }

    #[test]
    fn refuses_stock_volume_ids_and_names() {
        for id in [0, 1, 2, 3, 4, 5, 6, 10, 13, 17, 18, 19, -1] {
            assert!(assert_safe_vol_id(id, "test").is_err());
        }
        assert!(assert_safe_vol_id(20, "test").is_ok());
        assert!(assert_safe_vol_id(25, "test").is_ok());
        for name in RESERVED_STOCK_VOL_NAMES {
            assert!(assert_safe_vol_name(name).is_err());
        }
        assert!(assert_safe_vol_name("tewa_uboot").is_ok());
    }

    #[test]
    fn computes_uboot_reserved_pebs_with_minimum_ten() {
        assert_eq!(uboot_reserved_pebs(737_680, 126_976).unwrap(), 10);
        assert_eq!(uboot_reserved_pebs(1_269_761, 126_976).unwrap(), 11);
    }

    #[test]
    fn picks_preferred_or_free_staging_vol_id() {
        let vol = |vol_id: i32, name: &str| UbiVolume {
            vol_id,
            name: name.to_string(),
            vol_type: "static".to_string(),
            data_bytes: 0,
            reserved_ebs: 1,
            path: PathBuf::from(format!("/dev/ubi0_{vol_id}")),
        };
        let list = vec![vol(0, "apps"), vol(20, "tewa_uboot"), vol(25, "other")];
        assert_eq!(choose_free_vol_id(&list, 25, 25).unwrap(), 26);
        assert_eq!(choose_free_vol_id(&[vol(0, "apps")], 20, 20).unwrap(), 20);
    }

    #[test]
    fn discovers_ubi_from_linux_eraseblock_size_sysfs() {
        let root = std::env::temp_dir().join(format!(
            "bcm685xx_ubi_sysfs_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let ubi0 = root.join("ubi0");
        let vol0 = root.join("ubi0_0");
        fs::create_dir_all(&ubi0).unwrap();
        fs::create_dir_all(&vol0).unwrap();
        // Real Linux drivers/mtd/ubi/build.c exposes `eraseblock_size` (never `leb_size`).
        fs::write(ubi0.join("eraseblock_size"), "126976\n").unwrap();
        fs::write(ubi0.join("avail_eraseblocks"), "420\n").unwrap();
        fs::write(ubi0.join("total_eraseblocks"), "2020\n").unwrap();
        fs::write(ubi0.join("bad_peb_count"), "2\n").unwrap();
        fs::write(ubi0.join("mtd_num"), "2\n").unwrap();
        fs::write(vol0.join("name"), "apps\n").unwrap();
        fs::write(vol0.join("type"), "dynamic\n").unwrap();
        fs::write(vol0.join("data_bytes"), "1048576\n").unwrap();
        fs::write(vol0.join("reserved_ebs"), "10\n").unwrap();

        let (info, vols) = discover_ubi_in(&root, 0).unwrap();
        assert_eq!(info.leb_size, 126_976);
        assert_eq!(info.avail_eraseblocks, 420);
        assert_eq!(info.total_eraseblocks, 2020);
        assert_eq!(info.bad_peb_count, 2);
        assert_eq!(info.mtd_num, Some(2));
        assert_eq!(vols.len(), 1);
        assert_eq!(vols[0].name, "apps");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parses_sysfs_dev_major_minor() {
        assert_eq!(parse_sysfs_dev_num("249:21\n").unwrap(), (249, 21));
        assert!(parse_sysfs_dev_num("invalid").is_err());
    }
}
