// SPDX-License-Identifier: GPL-2.0-or-later

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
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

pub const VOL_ID_TEWA_UBOOT: i32 = 20;
pub const VOL_ID_TEWA_MODE: i32 = 21;
pub const VOL_ID_TEWA_ENV: i32 = 22;
pub const VOL_ID_TEWA_ENV_R: i32 = 23;

pub const VOL_NAME_TEWA_UBOOT: &str = "tewa_uboot";
pub const VOL_NAME_TEWA_UBOOT_NEW: &str = "tewa_uboot.new";
pub const VOL_NAME_TEWA_UBOOT_OLD: &str = "tewa_uboot.old";
pub const VOL_NAME_TEWA_MODE: &str = "tewa_mode";
pub const VOL_NAME_TEWA_ENV: &str = "tewa_env";
pub const VOL_NAME_TEWA_ENV_R: &str = "tewa_env_r";

/// Name prefix used by the board's U-Boot (see U-Boot CONFIG_BCM685XX_NAME_PREFIX).
/// The TEWA-1108V board uses "tewa", the FiberHome HG5382A3 uses "hg5382a3".
pub const PREFIX_TEWA: &str = "tewa";
pub const PREFIX_HG5382A3: &str = "hg5382a3";

/// Board-specific persistent UBI volume names derived from a name prefix.
#[derive(Debug, Clone)]
pub struct PersistNames {
    pub prefix: String,
    pub uboot: String,
    pub uboot_new: String,
    pub uboot_old: String,
    pub mode: String,
    pub env: String,
    pub env_r: String,
}

impl PersistNames {
    pub fn new(prefix: &str) -> Self {
        Self {
            prefix: prefix.to_string(),
            uboot: format!("{prefix}_uboot"),
            uboot_new: format!("{prefix}_uboot.new"),
            uboot_old: format!("{prefix}_uboot.old"),
            mode: format!("{prefix}_mode"),
            env: format!("{prefix}_env"),
            env_r: format!("{prefix}_env_r"),
        }
    }
    pub fn tewa() -> Self { Self::new(PREFIX_TEWA) }
    pub fn hg5382a3() -> Self { Self::new(PREFIX_HG5382A3) }
}

pub const STOCK_BACKUP_VOL_NAMES: &[&str] = &["bob", "data", "rootfs2", "frwk2"];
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

impl UbiVolume {
    pub fn is_recommended_backup(&self) -> bool {
        STOCK_BACKUP_VOL_NAMES.contains(&self.name.as_str())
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

pub fn discover_ubi0() -> Result<(UbiInfo, Vec<UbiVolume>), String> {
    let base = Path::new(UBI_SYSFS_DIR);
    if !base.exists() {
        return Err(format!("{UBI_SYSFS_DIR} not found; is ubi0 attached?"));
    }
    let leb_size = read_sysfs_u64(base, "leb_size")
        .or_else(|_| read_sysfs_u64(base, "eraseblock_size"))
        .map_err(|e| format!("Reading ubi0 leb_size/eraseblock_size failed: {e}"))?;
    let avail_eraseblocks = read_sysfs_u64(base, "avail_eraseblocks")
        .map_err(|e| format!("Reading ubi0 avail_eraseblocks failed: {e}"))?;
    let total_eraseblocks = read_sysfs_u64(base, "total_eraseblocks")
        .map_err(|e| format!("Reading ubi0 total_eraseblocks failed: {e}"))?;
    let bad_peb_count = read_sysfs_u64(base, "bad_peb_count").unwrap_or(0);
    let mtd_num = read_sysfs_u64(base, "mtd_num").ok().map(|v| v as u32);

    let mut volumes = Vec::new();
    let entries = fs::read_dir("/sys/class/ubi")
        .map_err(|e| format!("Reading /sys/class/ubi failed: {e}"))?;
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(fname_str) = fname.to_str() else {
            continue;
        };
        let Some(suffix) = fname_str.strip_prefix("ubi0_") else {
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
            path: PathBuf::from(format!("/dev/ubi0_{vol_id}")),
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
    rmvol_impl(ctrl, vol_id, name, false)
}

fn rmvol_allow_verified_hg_bset(ctrl: &File, vol_id: i32, name: &str) -> Result<(), String> {
    // Only exact redundant B-set slots validated by caller (SHA-256 match with A).
    if !matches!((name, vol_id), ("bootfs2", 5) | ("felix2", 8)) {
        return Err(format!("Refusing non-B-set removal {name} on vol_id {vol_id}"));
    }
    rmvol_impl(ctrl, vol_id, name, true)
}

fn rmvol_impl(ctrl: &File, vol_id: i32, name: &str, allow_low: bool) -> Result<(), String> {
    if !allow_low {
        assert_safe_vol_id(vol_id, "UBI_IOCRMVOL")?;
        assert_safe_vol_name(name)?;
    }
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
    let deadline = Instant::now() + Duration::from_secs(3);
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

/// Detach a UBI device (UBI_IOCDET on /dev/ubi_ctrl) so its MTD can be erased.
pub fn detach_ubi(ubi_num: i32) -> Result<(), String> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/ubi_ctrl")
        .map_err(|e| format!("Opening /dev/ubi_ctrl failed: {e}"))?;
    let mut num = ubi_num;
    // UBI_IOCDET = _IOW('o', 65, __s32)
    let cmd = iow(UBI_IOC_MAGIC, 65, std::mem::size_of::<i32>());
    let rc = unsafe { libc::ioctl(f.as_raw_fd(), cmd, &mut num) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        // ENODEV/EINVAL means it was not attached -> fine
        if err.raw_os_error() == Some(libc::ENODEV)
            || err.raw_os_error() == Some(libc::EINVAL)
        {
            return Ok(());
        }
        return Err(format!("UBI_IOCDET(ubi{ubi_num}) failed: {err}"));
    }
    Ok(())
}

/// Public wrapper: rename a single UBI volume (UBI_IOCRNVOL).
pub fn rename_volume(vol_id: i32, new_name: &str) -> Result<(), String> {
    let ctrl = open_ubi_ctrl()?;
    rnvol(&ctrl, &[(vol_id, new_name)])
}

/// Read the first `len` bytes of a UBI volume char device.
pub fn read_volume(vol_id: i32, len: usize) -> Result<Vec<u8>, String> {
    let path = format!("/dev/ubi0_{vol_id}");
    let mut f = File::open(&path).map_err(|e| format!("Opening {path} failed: {e}"))?;
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf).map_err(|e| format!("Reading {path} failed: {e}"))?;
    Ok(buf)
}

pub fn vol_update_and_verify_pub(vol_id: i32, name: &str, data: &[u8]) -> Result<String, String> {
    vol_update_and_verify(vol_id, name, data)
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

/// OEM OS volumes that are removed during the TEWA-1108V-style clean rebuild.
/// The FLD boot chain (`metadata1/2`, `bootfs1`, `bootfs2`) is never touched.
pub const HG_OEM_OS_VOLUMES: &[(&str, i32)] = &[
    ("rootfs1", 4),
    ("rootfs2", 6),
    ("felix1", 7),
    ("felix2", 8),
];

fn rmvol_allow_hg_oem_os(ctrl: &File, vol_id: i32, name: &str) -> Result<(), String> {
    if !HG_OEM_OS_VOLUMES
        .iter()
        .any(|(n, id)| *n == name && *id == vol_id)
    {
        return Err(format!(
            "Refusing to remove {name} on vol_id {vol_id}: not a known HG5382A3 OEM OS volume"
        ));
    }
    rmvol_impl(ctrl, vol_id, name, true)
}

/// Remove the OEM Linux/app volumes on ubi0 (`rootfs1`, `rootfs2`, `felix1`,
/// `felix2`), keeping the FLD boot chain intact.  No-op for missing volumes.
pub fn remove_hg_oem_os_volumes() -> Result<Vec<String>, String> {
    let ctrl = open_ubi_ctrl()?;
    let mut removed = Vec::new();
    for (name, id) in HG_OEM_OS_VOLUMES {
        let (_, vols) = discover_ubi0()?;
        if let Some(v) = vols.iter().find(|v| v.name == *name && v.vol_id == *id).cloned() {
            ensure_vol_not_mounted(name)?;
            rmvol_allow_hg_oem_os(&ctrl, v.vol_id, name)?;
            removed.push(format!("{name}(vol_id={})", v.vol_id));
        }
    }
    Ok(removed)
}

/// Removes the OEM OS volumes that are neither mounted nor in use right now.
/// On the running OEM Linux this is only `rootfs2` (vol 6) and `felix2`
/// (vol 8); `rootfs1` (6) and `felix1` (7) hold the live rootfs/preset blocks
/// and can only be removed after the switch to the new U-Boot.
pub fn remove_unmounted_hg_oem_os_volumes() -> Result<Vec<String>, String> {
    let ctrl = open_ubi_ctrl()?;
    let mut removed = Vec::new();
    for (name, id) in HG_OEM_OS_VOLUMES {
        let (_, vols) = discover_ubi0()?;
        if let Some(v) = vols.iter().find(|v| v.name == *name && v.vol_id == *id).cloned() {
            // Skip volumes that are currently mounted (rootfs1 / felix1 while OEM runs).
            // They may be mounted either via ubiblock (`/dev/ubiblock0_<id>`,
            // overlay squashfs) or directly (`ubi0:<name>`).
            let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
            let needle = format!("ubi0:{name} ");
            let blk = format!("/dev/ubiblock0_{}", v.vol_id);
            if mounts.lines().any(|l| l.starts_with(&needle) || l.starts_with(&blk)) {
                continue;
            }
            // A ubiblock device may exist (e.g. ubiblock0_6 for rootfs2); detach it
            // before removing the volume, otherwise rmvol fails with EBUSY.
            let ubiblk = format!("/dev/ubiblock0_{}", v.vol_id);
            if Path::new(&ubiblk).exists() {
                let st = std::process::Command::new("/bin/ubiblock")
                    .args(["-r", &format!("/dev/ubi0_{}", v.vol_id)])
                    .status();
                match st {
                    Ok(s) if s.success() => {}
                    other => {
                        return Err(format!(
                            "ubiblock -r failed for '{name}' ({other:?}); refusing to remove"
                        ));
                    }
                }
            }
            rmvol_allow_hg_oem_os(&ctrl, v.vol_id, name)?;
            removed.push(format!("{name}(vol_id={})", v.vol_id));
        }
    }
    Ok(removed)
}

/// Create the `rootfs_data` dynamic overlay volume using all remaining PEBs and
/// write an embedded empty UBIFS image so first boot has a working overlay.
pub fn install_rootfs_data_volume() -> Result<(i32, u64), String> {
    const UBIFS_IMG: &[u8] = include_bytes!("rootfs_data.ubifs");
    let ctrl = open_ubi_ctrl()?;
    let (info, volumes) = discover_ubi0()?;
    let leb = info.leb_size;

    // Remove an existing old rootfs_data (may be on a low vol_id).
    if let Some(old) = volumes.iter().find(|v| v.name == "rootfs_data").cloned() {
        ensure_vol_not_mounted("rootfs_data")?;
        rmvol_impl(&ctrl, old.vol_id, "rootfs_data", true)?;
    }

    let (info, volumes) = discover_ubi0()?;
    if info.avail_eraseblocks == 0 {
        return Err("No free PEBs left for rootfs_data".into());
    }
    let pebs = info.avail_eraseblocks;
    let vol_id = choose_free_vol_id(&volumes, 25, 20)?;
    mkvol(&ctrl, vol_id, (pebs * leb) as i64, false, "rootfs_data")?;
    vol_update_and_verify(vol_id, "rootfs_data", UBIFS_IMG)?;
    Ok((vol_id, pebs))
}

/// HG5382A3 redundant B-set volumes on `image` (ubi0):
///   bootfs2 (vol 5), rootfs2 (vol 6), felix2 (vol 8).
/// These are byte-identical to bootfs1/rootfs1/felix1 (verified by backup MD5s)
/// and unused by the running rootfs1 OS. NEVER touch bootfs1/rootfs1/felix1,
/// metadata1/2, Apps/data (in `ipg` / ubi1).
pub const HG_REDUNDANT_B_VOLUMES: &[&str] = &["bootfs2", "felix2"];

fn ensure_vol_not_mounted(name: &str) -> Result<(), String> {
    let mounts = fs::read_to_string("/proc/mounts")
        .map_err(|e| format!("Reading /proc/mounts failed: {e}"))?;
    let needle = format!("ubi0:{name} ");
    if mounts.lines().any(|l| l.starts_with(&needle)) {
        return Err(format!("Refusing: volume '{name}' is currently mounted in /proc/mounts"));
    }
    Ok(())
}

pub fn reclaim_hg_redundant_b_pebs() -> Result<(Vec<String>, u64), String> {
    // Require system image mtd2 ("image") and not "ipg" (ubi1).
    let (_, vols0) = discover_ubi0()?;
    let has_running_root = vols0.iter().any(|v| v.name == "rootfs1");
    if !has_running_root {
        return Err("ubi0 does not contain rootfs1 (not the expected HG image layout)".into());
    }
    for name in HG_REDUNDANT_B_VOLUMES {
        ensure_vol_not_mounted(name)?;
    }

    let ctrl = open_ubi_ctrl()?;
    let mut removed = Vec::new();
    for name in HG_REDUNDANT_B_VOLUMES {
        let (_, vols_now) = discover_ubi0()?;
        if let Some(v) = vols_now.iter().find(|v| v.name == *name).cloned() {
            // Refuse non-standard vol_ids (<20) UNLESS they are the exact standard B-set slots (5, 6, 8).
            let standard_slot = matches!((name.to_string().as_str(), v.vol_id), ("bootfs2", 5) | ("felix2", 8));
            if !standard_slot && v.vol_id < MIN_CUSTOM_VOL_ID {
                return Err(format!(
                    "Refusing to remove '{name}' at unexpected non-custom vol_id {} (expected slots 5/6/8)",
                    v.vol_id
                ));
            }
            // Tear down ubiblock device if one exists for this volume (e.g. ubiblock0_6).
            let ubiblk = format!("/dev/ubiblock0_{}", v.vol_id);
            if Path::new(&ubiblk).exists() {
                let status = std::process::Command::new("/bin/ubiblock")
                    .args(["-r", &format!("/dev/ubi0_{}", v.vol_id)])
                    .status()
                    .map_err(|e| format!("Running /bin/ubiblock -r for {name} failed: {e}"))?;
                if !status.success() {
                    return Err(format!("ubiblock -r failed for '{name}' (in use?). Aborting."));
                }
            }
            // Safety check: verify the B volume content is byte-identical to its A counterpart
            // before deleting it, so rollback to stock A remains guaranteed.
            let a_name = name.trim_end_matches('2').to_string() + "1";
            if let Some(av) = vols_now.iter().find(|x| x.name == a_name) {
                let a_path = format!("/dev/ubi0_{}", av.vol_id);
                let b_path = format!("/dev/ubi0_{}", v.vol_id);
                let len = av.data_bytes.min(v.data_bytes);
                if av.data_bytes != v.data_bytes || len == 0 {
                    return Err(format!(
                        "Refusing to remove '{name}': data_bytes {} != '{a_name}' data_bytes {}; run A/B sync first",
                        v.data_bytes, av.data_bytes
                    ));
                }
                let sha_a = sha256_volume(Path::new(&a_path), len).map_err(|e| format!("hash {a_name}: {e}"))?;
                let sha_b = sha256_volume(Path::new(&b_path), len).map_err(|e| format!("hash {name}: {e}"))?;
                if sha_a != sha_b {
                    return Err(format!("Refusing to remove '{name}': SHA-256 differs from '{a_name}'"));
                }
            } else {
                return Err(format!("Counterpart A volume '{a_name}' not found; refusing to remove '{name}'"));
            }
            rmvol_allow_verified_hg_bset(&ctrl, v.vol_id, name)?;
            removed.push(format!("{name}(id={})", v.vol_id));
        }
    }

    let info_after = discover_ubi0()?.0;
    Ok((removed, info_after.avail_eraseblocks))
}

/// Create or update a volume on ubi0 for OpenWrt ("owrt", dynamic FIT container)
/// or the 64 KiB factory image ("factory", static).
/// Uses staging name + readback verification + atomic rename, vol_id >= 20.
pub fn install_named_data_volume(
    name: &str,
    data: &[u8],
    preferred_vol_id: i32,
    static_vol: bool,
) -> Result<(i32, u64), String> {
    if !matches!(name, "owrt" | "factory") {
        return Err(format!("Refusing to create non-whitelisted volume '{name}'"));
    }
    let ctrl = open_ubi_ctrl()?;
    let staging_name = format!("{name}.new");
    let (info, mut volumes) = discover_ubi0()?;
    let leb = info.leb_size;

    if let Some(stale) = volumes.iter().find(|v| v.name == staging_name).cloned() {
        assert_safe_vol_id(stale.vol_id, "cleanup stale staging")?;
        rmvol(&ctrl, stale.vol_id, &stale.name)?;
    }

    let (_, volumes_now) = discover_ubi0()?;
    let needed_pebs = (data.len() as u64).div_ceil(leb);
    let existing = volumes_now.iter().find(|v| v.name == name).cloned();
    let avail_with_existing = info.avail_eraseblocks
        + existing.as_ref().map(|v| v.reserved_ebs).unwrap_or(0);
    if avail_with_existing < needed_pebs {
        return Err(format!(
            "Insufficient UBI space for '{name}': need {needed_pebs} PEBs, available {} (incl existing '{}')",
            avail_with_existing,
            existing.as_ref().map(|v| v.name.as_str()).unwrap_or("-")
        ));
    }

    let vol_id = if existing.is_some() {
        choose_free_vol_id(&volumes_now, 25, 25)?
    } else {
        choose_free_vol_id(&volumes_now, preferred_vol_id, 20)?
    };
    let bytes = (needed_pebs * leb) as i64;
    mkvol(&ctrl, vol_id, bytes, static_vol, &staging_name)?;
    if let Err(err) = vol_update_and_verify(vol_id, &staging_name, data) {
        let _ = rmvol(&ctrl, vol_id, &staging_name);
        return Err(err);
    }

    if let Some(old) = existing {
        if old.vol_id < 20 {
            // Existing OEM volume with custom name on low ID: do NOT touch it blindly.
            let _ = rmvol(&ctrl, vol_id, &staging_name);
            return Err(format!("Existing '{name}' is on reserved vol_id {}; refusing to overwrite", old.vol_id));
        }
        let old_name = format!("{name}.old");
        rnvol(&ctrl, &[(old.vol_id, old_name.as_str()), (vol_id, name)])
            .and_then(|()| rmvol(&ctrl, old.vol_id, old_name.as_str()))?;
    } else {
        rnvol(&ctrl, &[(vol_id, name)])?;
    }
    volumes.retain(|v| v.name != staging_name);
    Ok((vol_id, needed_pebs))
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

pub fn install_phase_a_volumes(
    uboot_data: &[u8],
    stock_env: &UEnv,
    names: &PersistNames,
) -> Result<PhaseAResult, String> {
    let (info, mut volumes) = discover_ubi0()?;
    let leb = info.leb_size;
    let ctrl = open_ubi_ctrl()?;

    // Clean up any stale staging/old volumes only if strictly vol_id >= 20.
    for stale_name in [names.uboot_new.as_str(), names.uboot_old.as_str()] {
        if let Some(stale) = volumes.iter().find(|v| v.name == stale_name).cloned() {
            assert_safe_vol_id(stale.vol_id, "cleanup stale volume")?;
            rmvol(&ctrl, stale.vol_id, stale_name)?;
            volumes.retain(|v| v.vol_id != stale.vol_id);
        }
    }

    // Refuse if any tewa_* name collides with a stock vol_id < 20.
    for target in [
        names.uboot.as_str(),
        names.mode.as_str(),
        names.env.as_str(),
        names.env_r.as_str(),
    ] {
        if let Some(v) = volumes.iter().find(|v| v.name == target) {
            assert_safe_vol_id(v.vol_id, target)?;
        }
    }

    // Calculate upfront PEB requirement before creating anything.
    let (info, volumes) = discover_ubi0()?;
    let uboot_pebs = uboot_reserved_pebs(uboot_data.len(), leb)?;
    let existing_mode = volumes.iter().find(|v| v.name == names.mode.as_str()).cloned();
    let existing_env = volumes.iter().find(|v| v.name == names.env.as_str()).cloned();
    let existing_env_r = volumes
        .iter()
        .find(|v| v.name == names.env_r.as_str())
        .cloned();
    let existing_uboot = volumes
        .iter()
        .find(|v| v.name == names.uboot.as_str())
        .cloned();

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

    // 1. Atomic staging install of static `tewa_uboot`.
    let staging_id = if existing_uboot.is_some() {
        choose_free_vol_id(&volumes, MIN_STAGING_VOL_ID, MIN_STAGING_VOL_ID)?
    } else {
        choose_free_vol_id(&volumes, VOL_ID_TEWA_UBOOT, MIN_CUSTOM_VOL_ID)?
    };
    let uboot_bytes = (uboot_pebs * leb) as i64;
    mkvol(&ctrl, staging_id, uboot_bytes, true, names.uboot_new.as_str())?;

    let uboot_sha256 = match vol_update_and_verify(staging_id, names.uboot_new.as_str(), uboot_data)
    {
        Ok(sha) => sha,
        Err(err) => {
            let _ = rmvol(&ctrl, staging_id, names.uboot_new.as_str());
            return Err(err);
        }
    };

    let rename_res = if let Some(old) = existing_uboot {
        rnvol(
            &ctrl,
            &[
                (old.vol_id, names.uboot_old.as_str()),
                (staging_id, names.uboot.as_str()),
            ],
        )
        .and_then(|()| rmvol(&ctrl, old.vol_id, names.uboot_old.as_str()))
    } else {
        rnvol(&ctrl, &[(staging_id, names.uboot.as_str())])
    };
    if let Err(err) = rename_res {
        let _ = rmvol(&ctrl, staging_id, names.uboot_new.as_str());
        return Err(err);
    }

    // Refresh list after tewa_uboot creation/swap.
    let (_, volumes) = discover_ubi0()?;

    // 2. Ensure `tewa_mode` (vol_id=21, dynamic, 1 LEB, initialized to 4 zero bytes).
    let mode_vol_id = if let Some(existing) = existing_mode {
        assert_safe_vol_id(existing.vol_id, names.mode.as_str())?;
        if existing.vol_type != "dynamic" {
            return Err(format!(
                "Existing tewa_mode (vol_id={}) is not dynamic ({})",
                existing.vol_id, existing.vol_type
            ));
        }
        existing.vol_id
    } else {
        let id = choose_free_vol_id(&volumes, VOL_ID_TEWA_MODE, MIN_CUSTOM_VOL_ID)?;
        mkvol(&ctrl, id, leb as i64, false, names.mode.as_str())?;
        id
    };
    vol_update_and_verify(mode_vol_id, names.mode.as_str(), &[0u8; 4])?;

    // Refresh list before creating env volumes.
    let (_, volumes) = discover_ubi0()?;

    // 3. Ensure `tewa_env` (vol_id=22) and `tewa_env_r` (vol_id=23), dynamic, 1 LEB each.
    let mut env_seeded = false;
    let env_vol_id = if let Some(existing) = existing_env {
        assert_safe_vol_id(existing.vol_id, names.env.as_str())?;
        existing.vol_id
    } else {
        let id = choose_free_vol_id(&volumes, VOL_ID_TEWA_ENV, MIN_CUSTOM_VOL_ID)?;
        mkvol(&ctrl, id, leb as i64, false, names.env.as_str())?;
        let blob = uenv::encode_redundant_env(stock_env, 1, names)?;
        vol_update_and_verify(id, names.env.as_str(), &blob)?;
        env_seeded = true;
        id
    };

    let (_, volumes) = discover_ubi0()?;
    let env_r_vol_id = if let Some(existing) = existing_env_r {
        assert_safe_vol_id(existing.vol_id, names.env_r.as_str())?;
        existing.vol_id
    } else {
        let id = choose_free_vol_id(&volumes, VOL_ID_TEWA_ENV_R, MIN_CUSTOM_VOL_ID)?;
        mkvol(&ctrl, id, leb as i64, false, names.env_r.as_str())?;
        let blob = uenv::encode_redundant_env(stock_env, 0, names)?;
        vol_update_and_verify(id, names.env_r.as_str(), &blob)?;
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
}
