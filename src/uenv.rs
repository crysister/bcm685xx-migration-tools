// SPDX-License-Identifier: GPL-2.0-or-later

use crate::board::BoardProfile;
use crate::hash;

pub const LOADER_SIZE: usize = 0x20_0000;
pub const PEB_SIZE: usize = 0x2_0000;
pub const PAGE_SIZE: usize = 0x800;

pub const UENV_MAGIC: u32 = 0x7545_6e76;
pub const UENV_ENV_SIZE: usize = 0x4000;
pub const UENV_HEADER_SIZE: usize = 12;
pub const UENV_DATA_SIZE: usize = UENV_ENV_SIZE - 4; // 16380 bytes covered by CRC32
pub const UENV_RECORD_SIZE: usize = UENV_HEADER_SIZE + UENV_DATA_SIZE; // 0x4008 = 16392 bytes
pub const UENV_MAX_ACTIVE_BYTES: usize = 8184; // strict `< 8184` so stock U-Boot 16K->8K resize never truncates

pub const PEB2_OFFSET: usize = 0x04_0000;
pub const PEB5_OFFSET: usize = 0x0a_0000;
pub const UENV0_OFFSET: usize = 0x04_0000;
pub const UENV1_OFFSET: usize = 0x0a_f000; // TEWA-1108V
pub const HG_UENV1_OFFSET: usize = 0x0b_5000; // FiberHome HG5382A3
pub const UENV1_REL_IN_PEB5: usize = UENV1_OFFSET - PEB5_OFFSET; // 0x0f000
pub const HG_UENV1_REL_IN_PEB5: usize = HG_UENV1_OFFSET - PEB5_OFFSET; // 0x15000

pub const MCB_MAGIC: u32 = 0x00cb_00cb;
pub const SPL_HEADER_MAGIC: u32 = 0x0002_ce92;

// TEWA-1108V loader sibling offsets
pub const MCB1_OFFSET: usize = 0x04_5000;
pub const SPL2_OFFSET: usize = 0x04_b000;
pub const MCB2_OFFSET: usize = 0x0a_9000;
pub const MCB3_OFFSET: usize = 0x0b_4000;
pub const SPL3_OFFSET: usize = 0x0b_a000;

// FiberHome HG5382A3 loader sibling offsets (verified on live mtd0-brcmnand-full.bin)
pub const HG_SPL1_OFFSET: usize = 0x00_0000;
pub const HG_MCB1_OFFSET: usize = 0x04_5000;
pub const HG_SPL2_OFFSET: usize = 0x04_a000;
pub const HG_MCB2_OFFSET: usize = 0x0b_0000;
pub const HG_MCB3_OFFSET: usize = 0x0b_a000;
pub const HG_SPL3_OFFSET: usize = 0x0b_f000;

pub const REDUND_ENV_SIZE: usize = 0x4000;
pub const TEWA_REDUND_ENV_SIZE: usize = REDUND_ENV_SIZE;

pub const STOCK_BOOTCMD: &str = "run once;sdk boot_img";

/// Unified board-agnostic BCM68560 chain-load commands (works identically on
/// TEWA-1108V and FiberHome HG5382A3 without `mw`, loading PIE U-Boot @ 0x06000000).
pub const BCM_BOOTCMD: &str = "run bcm_chain";
pub const BCM_GO: &str =
    "if ubi read 0x06000000 uboot; then go 0x06000000; fi;run stock_boot";
pub const BCM_CHAIN: &str =
    "ubi part image;ubi read 0x02000000 uboot_mode 4;if itest.l *0x02000000 == 0x53544f4b; then run stock_boot; else run bcm_go; fi";

/// FiberHome HG5382A3 3-partition 253 MiB `mtdparts` (2 commas keep OEM U-Boot
/// `0x100a1c0` from resetting to the 164 MiB 4-partition table, exposing 2024 PEBs).
pub const HG_MTDIDS: &str = "nand0=brcmnand.0";
pub const HG_MTDPARTS_EXPANDED: &str =
    "brcmnand.0:2097152(loader),265289728@2097152(image),1048576@267386880(rsvd)";

// Legacy TEWA constants kept for test & uninstall compatibility
pub const TEWA_BOOTCMD: &str = "run tewa_chain";
pub const TEWA_ONCE: &str =
    "mw.l 0x02000000 0 1;ubi write 0x02000000 tewa_mode 4;run stock_boot";
pub const TEWA_GO: &str =
    "if ubi read 0x01000000 tewa_uboot; then go 0x01000000; fi;run stock_boot";
pub const TEWA_CHK: &str =
    "if itest.l *0x02000000 == 0x53544f4b; then run stock_boot; else run tewa_go; fi";
pub const TEWA_CHAIN: &str = "ubi part image;mw.l 0x02000000 0 1;ubi read 0x02000000 tewa_mode 4;if itest.l *0x02000000 == 0x4f4e4345; then run tewa_once; else run tewa_chk; fi";

const ALL_CHAIN_ENV_KEYS: &[&[u8]] = &[
    b"stock_boot",
    b"bcm_go",
    b"bcm_chain",
    b"tewa_once",
    b"tewa_go",
    b"tewa_chk",
    b"tewa_chain",
    b"hg5382a3_go",
    b"hg5382a3_chain",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoaderKind {
    Tewa1108v,
    FiberhomeHg5382a3,
}

impl LoaderKind {
    pub fn uenv1_offset(self) -> usize {
        match self {
            Self::Tewa1108v => UENV1_OFFSET,
            Self::FiberhomeHg5382a3 => HG_UENV1_OFFSET,
        }
    }

    pub fn uenv1_rel_in_peb5(self) -> usize {
        self.uenv1_offset() - PEB5_OFFSET
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UEnv {
    pub env_size: u32,
    pub crc: u32,
    pub entries: Vec<(Vec<u8>, Vec<u8>)>,
}

#[derive(Debug, Clone)]
pub struct LoaderCheck {
    pub kind: LoaderKind,
    pub uenv1_offset: usize,
    pub copy0_crc: u32,
    pub copy1_crc: u32,
    pub copies_match: bool,
    pub copy0_active_bytes: usize,
    pub bootcmd: String,
    pub ethaddr_raw: Option<Vec<u8>>,
    pub already_migrated: bool,
}

#[derive(Debug, Clone)]
pub struct LoaderPatchPlan {
    pub kind: LoaderKind,
    pub uenv1_offset: usize,
    pub old_copy0_crc: u32,
    pub old_copy1_crc: u32,
    pub new_crc: u32,
    pub new_active_bytes: usize,
    pub old_bootcmd: String,
    pub new_bootcmd: String,
    /// Complete replacement 128 KiB image for PEB 5 (`0x0a0000..0x0bffff`). Write FIRST.
    pub peb5: Vec<u8>,
    /// Complete replacement 128 KiB image for PEB 2 (`0x040000..0x05ffff`). Write SECOND.
    pub peb2: Vec<u8>,
    pub base_env: UEnv,
}

fn read_u32_le(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

impl UEnv {
    pub fn parse(record: &[u8]) -> Result<Self, String> {
        if record.len() < UENV_RECORD_SIZE {
            return Err(format!(
                "uEnv record too short: {} bytes (need {UENV_RECORD_SIZE})",
                record.len()
            ));
        }
        let magic = read_u32_le(record, 0).expect("header");
        if magic != UENV_MAGIC {
            return Err(format!(
                "Invalid uEnv magic 0x{magic:08x} (expected 0x{UENV_MAGIC:08x})"
            ));
        }
        let env_size = read_u32_le(record, 4).expect("header");
        if env_size as usize != UENV_ENV_SIZE {
            return Err(format!(
                "Unexpected uEnv size {env_size} (0x{env_size:x}); expected {UENV_ENV_SIZE} (0x{UENV_ENV_SIZE:x})"
            ));
        }
        let stored_crc = read_u32_le(record, 8).expect("header");
        let payload = &record[UENV_HEADER_SIZE..UENV_RECORD_SIZE];
        let computed_crc = hash::crc32(payload);
        if stored_crc != computed_crc {
            return Err(format!(
                "uEnv CRC32 mismatch: stored 0x{stored_crc:08x}, computed 0x{computed_crc:08x}"
            ));
        }

        let entries = parse_entries(payload)?;
        Ok(Self {
            env_size,
            crc: stored_crc,
            entries,
        })
    }

    pub fn active_bytes(&self) -> usize {
        if self.entries.is_empty() {
            return 2;
        }
        let mut total = 0usize;
        for (k, v) in &self.entries {
            total += k.len() + 1 + v.len() + 1;
        }
        total + 1
    }

    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|(k, _)| k.as_slice() == key)
            .map(|(_, v)| v.as_slice())
    }

    pub fn get_lossy(&self, key: &[u8]) -> Option<String> {
        self.get(key)
            .map(|v| String::from_utf8_lossy(v).into_owned())
    }

    pub fn set(&mut self, key: &[u8], value: &[u8]) -> Result<(), String> {
        if key.is_empty() || key.contains(&b'=') || key.contains(&0) {
            return Err("Invalid uEnv key".to_string());
        }
        if value.contains(&0) {
            return Err("uEnv value must not contain NUL bytes".to_string());
        }
        if let Some((_, existing)) = self.entries.iter_mut().find(|(k, _)| k.as_slice() == key) {
            existing.clear();
            existing.extend_from_slice(value);
        } else {
            self.entries.push((key.to_vec(), value.to_vec()));
        }
        Ok(())
    }

    pub fn remove(&mut self, key: &[u8]) {
        self.entries.retain(|(k, _)| k.as_slice() != key);
    }

    /// Encodes a Broadcom `uEnv` record of exactly `UENV_RECORD_SIZE` (0x4008) bytes,
    /// zero-padding unused bytes inside the 16380-byte CRC32 payload.
    pub fn encode(&self) -> Result<(Vec<u8>, u32, usize), String> {
        let mut payload = vec![0u8; UENV_DATA_SIZE];
        let mut pos = 0usize;
        for (k, v) in &self.entries {
            if k.is_empty() || k.contains(&b'=') || k.contains(&0) || v.contains(&0) {
                return Err("uEnv contains invalid key/value bytes".to_string());
            }
            let needed = k.len() + 1 + v.len() + 1;
            if pos + needed + 1 >= UENV_MAX_ACTIVE_BYTES {
                return Err(format!(
                    "uEnv active size would reach {} bytes (limit < {UENV_MAX_ACTIVE_BYTES} bytes)",
                    pos + needed + 1
                ));
            }
            payload[pos..pos + k.len()].copy_from_slice(k);
            pos += k.len();
            payload[pos] = b'=';
            pos += 1;
            payload[pos..pos + v.len()].copy_from_slice(v);
            pos += v.len();
            payload[pos] = 0;
            pos += 1;
        }
        let active_len = if self.entries.is_empty() { 2 } else { pos + 1 };
        if active_len >= UENV_MAX_ACTIVE_BYTES {
            return Err(format!(
                "uEnv active size {active_len} bytes must be strictly < {UENV_MAX_ACTIVE_BYTES} bytes"
            ));
        }
        let crc = hash::crc32(&payload);
        let mut record = Vec::with_capacity(UENV_RECORD_SIZE);
        record.extend_from_slice(&UENV_MAGIC.to_le_bytes());
        record.extend_from_slice(&(UENV_ENV_SIZE as u32).to_le_bytes());
        record.extend_from_slice(&crc.to_le_bytes());
        record.extend_from_slice(&payload);
        debug_assert_eq!(record.len(), UENV_RECORD_SIZE);
        Ok((record, crc, active_len))
    }

    fn is_custom_bootcmd(cmd: &[u8]) -> bool {
        cmd == BCM_BOOTCMD.as_bytes()
            || cmd == TEWA_BOOTCMD.as_bytes()
            || cmd == b"run hg5382a3_chain"
    }

    /// Install the unified board-agnostic `bcm_chain` (`uboot` @ `0x06000000`, `uboot_mode`).
    pub fn apply_bcm_chain(&mut self) -> Result<(), String> {
        let stock_boot = self
            .get(b"stock_boot")
            .filter(|v| !v.is_empty())
            .map(<[u8]>::to_vec)
            .or_else(|| {
                self.get(b"bootcmd")
                    .filter(|v| !v.is_empty() && !Self::is_custom_bootcmd(v))
                    .map(<[u8]>::to_vec)
            })
            .unwrap_or_else(|| STOCK_BOOTCMD.as_bytes().to_vec());

        // Remove any legacy tewa_* / hg5382a3_* chain keys before installing unified bcm_* keys.
        for key in ALL_CHAIN_ENV_KEYS {
            self.remove(key);
        }
        self.set(b"bootcmd", BCM_BOOTCMD.as_bytes())?;
        self.set(b"stock_boot", &stock_boot)?;
        self.set(b"bcm_go", BCM_GO.as_bytes())?;
        self.set(b"bcm_chain", BCM_CHAIN.as_bytes())?;
        Ok(())
    }

    pub fn apply_tewa_chain(&mut self) -> Result<(), String> {
        self.apply_bcm_chain()
    }

    pub fn remove_bcm_chain(&mut self) -> Result<(), String> {
        let restore_cmd = self
            .get(b"stock_boot")
            .filter(|v| !v.is_empty())
            .map(<[u8]>::to_vec)
            .unwrap_or_else(|| STOCK_BOOTCMD.as_bytes().to_vec());
        self.set(b"bootcmd", &restore_cmd)?;
        for key in ALL_CHAIN_ENV_KEYS {
            self.remove(key);
        }
        Ok(())
    }

    pub fn remove_tewa_chain(&mut self) -> Result<(), String> {
        self.remove_bcm_chain()
    }
}

fn parse_entries(payload: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
    let mut entries = Vec::new();
    let mut cursor = 0usize;
    if payload.first() == Some(&0) {
        return Ok(entries);
    }
    while cursor < payload.len() {
        let rel_end = payload[cursor..]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| "uEnv payload is missing NUL terminator".to_string())?;
        let raw = &payload[cursor..cursor + rel_end];
        let eq = raw
            .iter()
            .position(|&b| b == b'=')
            .ok_or_else(|| "uEnv entry is missing '=' delimiter".to_string())?;
        if eq == 0 {
            return Err("uEnv entry has an empty key".to_string());
        }
        entries.push((raw[..eq].to_vec(), raw[eq + 1..].to_vec()));
        cursor += rel_end + 1;
        if payload.get(cursor) == Some(&0) {
            return Ok(entries);
        }
    }
    Err("uEnv payload is missing terminating double-NUL".to_string())
}

pub fn detect_loader_kind(loader: &[u8]) -> Result<LoaderKind, String> {
    if loader.len() != LOADER_SIZE {
        return Err(format!(
            "Unexpected loader size {} (0x{:x}); expected {LOADER_SIZE} (0x{LOADER_SIZE:x})",
            loader.len(),
            loader.len()
        ));
    }
    if read_u32_le(loader, UENV0_OFFSET) != Some(UENV_MAGIC) {
        return Err(format!(
            "No valid uEnv magic at 0x{UENV0_OFFSET:06x}"
        ));
    }
    if read_u32_le(loader, HG_UENV1_OFFSET) == Some(UENV_MAGIC) {
        return Ok(LoaderKind::FiberhomeHg5382a3);
    }
    if read_u32_le(loader, UENV1_OFFSET) == Some(UENV_MAGIC) {
        return Ok(LoaderKind::Tewa1108v);
    }
    Err(format!(
        "No valid uEnv copy 1 magic found at 0x{UENV1_OFFSET:06x} (TEWA) or 0x{HG_UENV1_OFFSET:06x} (HG5382A3)"
    ))
}

pub fn verify_sibling_magics_for_kind(loader: &[u8], kind: LoaderKind) -> Result<(), String> {
    if loader.len() != LOADER_SIZE {
        return Err(format!(
            "Unexpected loader size {} (0x{:x}); expected {LOADER_SIZE} (0x{LOADER_SIZE:x})",
            loader.len(),
            loader.len()
        ));
    }
    let checks: &[(&str, usize, u32)] = match kind {
        LoaderKind::Tewa1108v => &[
            ("MCB1", MCB1_OFFSET, MCB_MAGIC),
            ("SPL2", SPL2_OFFSET, SPL_HEADER_MAGIC),
            ("MCB2", MCB2_OFFSET, MCB_MAGIC),
            ("MCB3", MCB3_OFFSET, MCB_MAGIC),
            ("SPL3", SPL3_OFFSET, SPL_HEADER_MAGIC),
        ],
        LoaderKind::FiberhomeHg5382a3 => &[
            ("SPL1", HG_SPL1_OFFSET, SPL_HEADER_MAGIC),
            ("MCB1", HG_MCB1_OFFSET, MCB_MAGIC),
            ("SPL2", HG_SPL2_OFFSET, SPL_HEADER_MAGIC),
            ("MCB2", HG_MCB2_OFFSET, MCB_MAGIC),
            ("MCB3", HG_MCB3_OFFSET, MCB_MAGIC),
            ("SPL3", HG_SPL3_OFFSET, SPL_HEADER_MAGIC),
        ],
    };
    for &(name, offset, expected) in checks {
        let actual = read_u32_le(loader, offset)
            .ok_or_else(|| format!("loader truncated reading {name} at 0x{offset:x}"))?;
        if actual != expected {
            return Err(format!(
                "Sibling header check failed: {name} at 0x{offset:06x} is 0x{actual:08x}, expected 0x{expected:08x}"
            ));
        }
    }
    Ok(())
}

pub fn verify_sibling_magics(loader: &[u8]) -> Result<(), String> {
    let kind = detect_loader_kind(loader)?;
    verify_sibling_magics_for_kind(loader, kind)
}

pub fn inspect_loader(loader: &[u8]) -> Result<(LoaderCheck, UEnv, UEnv), String> {
    let kind = detect_loader_kind(loader)?;
    verify_sibling_magics_for_kind(loader, kind)?;
    let uenv1_off = kind.uenv1_offset();
    let env0 = UEnv::parse(&loader[UENV0_OFFSET..UENV0_OFFSET + UENV_RECORD_SIZE])
        .map_err(|e| format!("uEnv copy 0 (PEB 2 @ 0x{UENV0_OFFSET:06x}): {e}"))?;
    let env1 = UEnv::parse(&loader[uenv1_off..uenv1_off + UENV_RECORD_SIZE])
        .map_err(|e| format!("uEnv copy 1 (PEB 5 @ 0x{uenv1_off:06x}): {e}"))?;
    let bootcmd = env0.get_lossy(b"bootcmd").unwrap_or_default();
    let already_migrated = (bootcmd == BCM_BOOTCMD && env0.get(b"bcm_chain").is_some())
        || (bootcmd == TEWA_BOOTCMD && env0.get(b"tewa_chain").is_some())
        || (bootcmd == "run hg5382a3_chain" && env0.get(b"hg5382a3_chain").is_some());
    let check = LoaderCheck {
        kind,
        uenv1_offset: uenv1_off,
        copy0_crc: env0.crc,
        copy1_crc: env1.crc,
        copies_match: env0.entries == env1.entries,
        copy0_active_bytes: env0.active_bytes(),
        bootcmd,
        ethaddr_raw: env0.get(b"ethaddr").map(<[u8]>::to_vec),
        already_migrated,
    };
    Ok((check, env0, env1))
}

pub fn build_patch_plan_custom(
    loader: &[u8],
    kind: LoaderKind,
    env0: &UEnv,
    env1: &UEnv,
    mut patched: UEnv,
) -> Result<LoaderPatchPlan, String> {
    let uenv1_off = kind.uenv1_offset();
    let uenv1_rel = kind.uenv1_rel_in_peb5();
    let old_bootcmd = env0.get_lossy(b"bootcmd").unwrap_or_default();
    let new_bootcmd = patched.get_lossy(b"bootcmd").unwrap_or_default();
    let (encoded, new_crc, new_active_bytes) = patched.encode()?;
    patched.crc = new_crc;

    let reparsed = UEnv::parse(&encoded)
        .map_err(|e| format!("Internal error: re-parsing encoded uEnv failed: {e}"))?;
    if reparsed.crc != new_crc || reparsed.entries != patched.entries {
        return Err("Internal error: encoded uEnv round-trip mismatch".to_string());
    }

    let mut peb5 = loader[PEB5_OFFSET..PEB5_OFFSET + PEB_SIZE].to_vec();
    peb5[uenv1_rel..uenv1_rel + UENV_RECORD_SIZE].copy_from_slice(&encoded);

    let mut peb2 = loader[PEB2_OFFSET..PEB2_OFFSET + PEB_SIZE].to_vec();
    peb2[..UENV_RECORD_SIZE].copy_from_slice(&encoded);

    if peb2[UENV_RECORD_SIZE..] != loader[PEB2_OFFSET + UENV_RECORD_SIZE..PEB2_OFFSET + PEB_SIZE] {
        return Err("Internal error: PEB 2 sibling region modified".to_string());
    }
    if peb5[..uenv1_rel] != loader[PEB5_OFFSET..PEB5_OFFSET + uenv1_rel] {
        return Err("Internal error: PEB 5 prefix region modified".to_string());
    }
    if peb5[uenv1_rel + UENV_RECORD_SIZE..]
        != loader[PEB5_OFFSET + uenv1_rel + UENV_RECORD_SIZE..PEB5_OFFSET + PEB_SIZE]
    {
        return Err("Internal error: PEB 5 suffix region modified".to_string());
    }

    let mut candidate = loader.to_vec();
    candidate[PEB5_OFFSET..PEB5_OFFSET + PEB_SIZE].copy_from_slice(&peb5);
    candidate[PEB2_OFFSET..PEB2_OFFSET + PEB_SIZE].copy_from_slice(&peb2);
    verify_sibling_magics_for_kind(&candidate, kind)?;

    Ok(LoaderPatchPlan {
        kind,
        uenv1_offset: uenv1_off,
        old_copy0_crc: env0.crc,
        old_copy1_crc: env1.crc,
        new_crc,
        new_active_bytes,
        old_bootcmd,
        new_bootcmd,
        peb5,
        peb2,
        base_env: env0.clone(),
    })
}

pub fn plan_install_for_board(
    loader: &[u8],
    board: BoardProfile,
    expand_hg_mtdparts: bool,
) -> Result<LoaderPatchPlan, String> {
    let (check, env0, env1) = inspect_loader(loader)?;
    match (board, check.kind) {
        (BoardProfile::Tewa1108v, LoaderKind::FiberhomeHg5382a3) => {
            return Err("Loader uEnv layout matches FiberHome HG5382A3 (0xb5000), not TEWA-1108V".to_string());
        }
        (BoardProfile::FiberhomeHg5382a3, LoaderKind::Tewa1108v) => {
            return Err("Loader uEnv layout matches TEWA-1108V (0xaf000), not FiberHome HG5382A3".to_string());
        }
        _ => {}
    }
    let mut patched = env0.clone();
    patched.apply_bcm_chain()?;
    if check.kind == LoaderKind::FiberhomeHg5382a3 && expand_hg_mtdparts {
        patched.set(b"mtdids", HG_MTDIDS.as_bytes())?;
        patched.set(b"mtdparts", HG_MTDPARTS_EXPANDED.as_bytes())?;
    }
    build_patch_plan_custom(loader, check.kind, &env0, &env1, patched)
}

/// Direct-bootfs1 build: rewrite only `mtdids`/`mtdparts` to the expanded 253 MiB
/// table.  `bootcmd`/chain variables are left untouched (the OEM U-Boot no longer
/// runs; if bootfs1 is ever bad and the SPL menu falls back to bootfs2, the OEM
/// U-Boot still reads them as before).
pub fn plan_install_direct(loader: &[u8]) -> Result<LoaderPatchPlan, String> {
    let (check, env0, env1) = inspect_loader(loader)?;
    if check.kind != LoaderKind::FiberhomeHg5382a3 {
        return Err("plan_install_direct is FiberHome HG5382A3 only".to_string());
    }
    let mut patched = env0.clone();
    patched.set(b"mtdids", HG_MTDIDS.as_bytes())?;
    patched.set(b"mtdparts", HG_MTDPARTS_EXPANDED.as_bytes())?;
    build_patch_plan_custom(loader, check.kind, &env0, &env1, patched)
}

pub fn plan_install(loader: &[u8]) -> Result<LoaderPatchPlan, String> {
    let (check, env0, env1) = inspect_loader(loader)?;
    let mut patched = env0.clone();
    patched.apply_bcm_chain()?;
    build_patch_plan_custom(loader, check.kind, &env0, &env1, patched)
}

pub fn plan_uninstall(loader: &[u8]) -> Result<LoaderPatchPlan, String> {
    let (check, env0, env1) = inspect_loader(loader)?;
    let mut patched = env0.clone();
    patched.remove_bcm_chain()?;
    build_patch_plan_custom(loader, check.kind, &env0, &env1, patched)
}

/// Builds a 2 MiB loader image patched to drop into OEM U-Boot shell (`bootcmd=printenv;bootdelay=0`).
pub fn plan_shell_loader(loader: &[u8]) -> Result<LoaderPatchPlan, String> {
    let (check, env0, env1) = inspect_loader(loader)?;
    let mut patched = env0.clone();
    patched.set(b"bootcmd", b"printenv")?;
    patched.set(b"bootdelay", b"0")?;
    build_patch_plan_custom(loader, check.kind, &env0, &env1, patched)
}

/// Validates a 2 MiB backup image before allowing rollback onto `loader`.
pub fn validate_backup_loader(loader: &[u8]) -> Result<(Vec<u8>, Vec<u8>, LoaderCheck), String> {
    let (check, _, _) = inspect_loader(loader)?;
    let peb5 = loader[PEB5_OFFSET..PEB5_OFFSET + PEB_SIZE].to_vec();
    let peb2 = loader[PEB2_OFFSET..PEB2_OFFSET + PEB_SIZE].to_vec();
    Ok((peb5, peb2, check))
}

/// Strips trailing ASCII `\r`/`\n` from a stock env value (e.g., `ethaddr=...\n`).
pub fn strip_trailing_newlines(raw: &[u8]) -> &[u8] {
    let mut end = raw.len();
    while end > 0 && matches!(raw[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    &raw[..end]
}

/// Builds a unified board-agnostic U-Boot `CONFIG_ENV_REDUNDANT` image (`0x4000`).
pub fn encode_redundant_env(
    stock_env: &UEnv,
    boot_default: &str,
    flags: u8,
) -> Result<Vec<u8>, String> {
    let mut entries: Vec<(&[u8], Vec<u8>)> = Vec::new();
    entries.push((b"boot_default", boot_default.as_bytes().to_vec()));
    entries.push((b"bootcmd", b"bcm_boot".to_vec()));
    if let Some(ethaddr) = stock_env.get(b"ethaddr") {
        let clean = strip_trailing_newlines(ethaddr);
        // FiberHome HG5382A3 stock loader uEnv carries a hardcoded placeholder MAC
        // on every unit; omit it so custom U-Boot applies the real MAC from factory.bin.
        let is_fh_placeholder = clean.eq_ignore_ascii_case(b"6c:9e:7c:00:00:01");
        if !clean.is_empty() && !is_fh_placeholder {
            entries.push((b"ethaddr", clean.to_vec()));
        }
    }
    entries.push((b"httpd_dhcp", b"1".to_vec()));
    entries.push((b"httpd_dhcp_end", b"192.168.1.199".to_vec()));
    entries.push((b"httpd_dhcp_start", b"192.168.1.100".to_vec()));
    entries.push((b"ipaddr", b"192.168.1.1".to_vec()));
    entries.push((b"loadaddr", b"0x08000000".to_vec()));
    entries.push((b"netmask", b"255.255.255.0".to_vec()));

    let mut buf = vec![0u8; REDUND_ENV_SIZE];
    buf[4] = flags;
    let mut pos = 5usize;
    for (k, v) in entries {
        let needed = k.len() + 1 + v.len() + 1;
        if pos + needed + 1 > buf.len() {
            return Err("Redundant U-Boot env overflow".to_string());
        }
        buf[pos..pos + k.len()].copy_from_slice(k);
        pos += k.len();
        buf[pos] = b'=';
        pos += 1;
        buf[pos..pos + v.len()].copy_from_slice(&v);
        pos += v.len();
        buf[pos] = 0;
        pos += 1;
    }
    let crc = hash::crc32(&buf[5..]);
    buf[0..4].copy_from_slice(&crc.to_le_bytes());
    Ok(buf)
}

pub fn encode_tewa_redundant_env(stock_env: &UEnv, flags: u8) -> Result<Vec<u8>, String> {
    encode_redundant_env(stock_env, "recovery", flags)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_tewa_loader() -> Vec<u8> {
        let mut loader = vec![0xaau8; LOADER_SIZE];
        loader[MCB1_OFFSET..MCB1_OFFSET + 4].copy_from_slice(&MCB_MAGIC.to_le_bytes());
        loader[SPL2_OFFSET..SPL2_OFFSET + 4].copy_from_slice(&SPL_HEADER_MAGIC.to_le_bytes());
        loader[MCB2_OFFSET..MCB2_OFFSET + 4].copy_from_slice(&MCB_MAGIC.to_le_bytes());
        loader[MCB3_OFFSET..MCB3_OFFSET + 4].copy_from_slice(&MCB_MAGIC.to_le_bytes());
        loader[SPL3_OFFSET..SPL3_OFFSET + 4].copy_from_slice(&SPL_HEADER_MAGIC.to_le_bytes());

        let env = UEnv {
            env_size: UENV_ENV_SIZE as u32,
            crc: 0,
            entries: vec![
                (b"bootcmd".to_vec(), STOCK_BOOTCMD.as_bytes().to_vec()),
                (b"ethaddr".to_vec(), b"02:00:00:00:00:01\n".to_vec()),
            ],
        };
        let (rec, _, _) = env.encode().unwrap();
        loader[UENV0_OFFSET..UENV0_OFFSET + UENV_RECORD_SIZE].copy_from_slice(&rec);
        loader[UENV1_OFFSET..UENV1_OFFSET + UENV_RECORD_SIZE].copy_from_slice(&rec);
        loader
    }

    fn synthetic_hg_loader() -> Vec<u8> {
        let mut loader = vec![0x55u8; LOADER_SIZE];
        loader[HG_SPL1_OFFSET..HG_SPL1_OFFSET + 4].copy_from_slice(&SPL_HEADER_MAGIC.to_le_bytes());
        loader[HG_MCB1_OFFSET..HG_MCB1_OFFSET + 4].copy_from_slice(&MCB_MAGIC.to_le_bytes());
        loader[HG_SPL2_OFFSET..HG_SPL2_OFFSET + 4].copy_from_slice(&SPL_HEADER_MAGIC.to_le_bytes());
        loader[HG_MCB2_OFFSET..HG_MCB2_OFFSET + 4].copy_from_slice(&MCB_MAGIC.to_le_bytes());
        loader[HG_MCB3_OFFSET..HG_MCB3_OFFSET + 4].copy_from_slice(&MCB_MAGIC.to_le_bytes());
        loader[HG_SPL3_OFFSET..HG_SPL3_OFFSET + 4].copy_from_slice(&SPL_HEADER_MAGIC.to_le_bytes());

        let env = UEnv {
            env_size: UENV_ENV_SIZE as u32,
            crc: 0,
            entries: vec![
                (b"boardid".to_vec(), b"968560REF".to_vec()),
                (b"bootcmd".to_vec(), b"printenv;run once;sdk boot_img".to_vec()),
                (b"ethaddr".to_vec(), b"6C:9E:7C:00:00:01".to_vec()),
                (b"mtdparts".to_vec(), b"brcmnand.0:2097152(loader),171966464@2097152(image),91226112@174063616(ipg),2097152@265289728(factory)".to_vec()),
            ],
        };
        let (rec, _, _) = env.encode().unwrap();
        loader[UENV0_OFFSET..UENV0_OFFSET + UENV_RECORD_SIZE].copy_from_slice(&rec);
        loader[HG_UENV1_OFFSET..HG_UENV1_OFFSET + UENV_RECORD_SIZE].copy_from_slice(&rec);
        loader
    }

    #[test]
    fn preserves_tewa_siblings_and_uses_unified_bcm_chain() {
        let orig = synthetic_tewa_loader();
        let plan = plan_install_for_board(&orig, BoardProfile::Tewa1108v, false).unwrap();
        assert_eq!(plan.kind, LoaderKind::Tewa1108v);
        let patched_env = UEnv::parse(&plan.peb2[..UENV_RECORD_SIZE]).unwrap();
        assert_eq!(patched_env.get(b"bootcmd"), Some(BCM_BOOTCMD.as_bytes()));
        assert_eq!(patched_env.get(b"bcm_chain"), Some(BCM_CHAIN.as_bytes()));
        assert_eq!(patched_env.get(b"bcm_go"), Some(BCM_GO.as_bytes()));
        assert_eq!(patched_env.get(b"ethaddr"), Some(b"02:00:00:00:00:01\n".as_slice()));

        let redund = encode_redundant_env(&plan.base_env, "recovery", 1).unwrap();
        let entries = parse_entries(&redund[5..]).unwrap();
        assert!(entries.contains(&(b"bootcmd".to_vec(), b"bcm_boot".to_vec())));
        assert!(entries.contains(&(b"boot_default".to_vec(), b"recovery".to_vec())));
        assert!(entries.contains(&(b"loadaddr".to_vec(), b"0x08000000".to_vec())));
        assert!(entries.contains(&(b"ethaddr".to_vec(), b"02:00:00:00:00:01".to_vec())));
    }

    #[test]
    fn patches_hg5382a3_stage1_and_expanded_253m_and_roundtrips_stock_bootcmd() {
        let orig = synthetic_hg_loader();
        let plan1 = plan_install_for_board(&orig, BoardProfile::FiberhomeHg5382a3, false).unwrap();
        assert_eq!(plan1.kind, LoaderKind::FiberhomeHg5382a3);
        assert_eq!(plan1.uenv1_offset, HG_UENV1_OFFSET);
        let env1 = UEnv::parse(&plan1.peb5[HG_UENV1_REL_IN_PEB5..HG_UENV1_REL_IN_PEB5 + UENV_RECORD_SIZE]).unwrap();
        assert_eq!(env1.get(b"bootcmd"), Some(BCM_BOOTCMD.as_bytes()));
        assert_eq!(env1.get(b"stock_boot"), Some(b"printenv;run once;sdk boot_img".as_slice()));
        assert!(!String::from_utf8_lossy(env1.get(b"bcm_chain").unwrap()).contains("mw"));
        assert!(String::from_utf8_lossy(env1.get(b"mtdparts").unwrap()).contains("171966464"));

        let plan2 = plan_install_for_board(&orig, BoardProfile::FiberhomeHg5382a3, true).unwrap();
        let env2 = UEnv::parse(&plan2.peb2[..UENV_RECORD_SIZE]).unwrap();
        assert_eq!(env2.get(b"mtdparts"), Some(HG_MTDPARTS_EXPANDED.as_bytes()));
        assert_eq!(
            String::from_utf8_lossy(env2.get(b"mtdparts").unwrap()).matches(',').count(),
            2
        );

        let mut migrated = orig.clone();
        migrated[PEB5_OFFSET..PEB5_OFFSET + PEB_SIZE].copy_from_slice(&plan1.peb5);
        migrated[PEB2_OFFSET..PEB2_OFFSET + PEB_SIZE].copy_from_slice(&plan1.peb2);
        let unplan = plan_uninstall(&migrated).unwrap();
        assert_eq!(unplan.new_bootcmd, "printenv;run once;sdk boot_img");
    }

    #[test]
    fn rejects_env_exceeding_8184_bytes_and_corrupt_siblings() {
        let env = UEnv {
            env_size: UENV_ENV_SIZE as u32,
            crc: 0,
            entries: vec![(b"big".to_vec(), vec![b'A'; 8200])],
        };
        assert!(env.encode().is_err());

        let mut loader = synthetic_tewa_loader();
        loader[MCB3_OFFSET] ^= 0xff;
        assert!(plan_install(&loader).is_err());
    }
}
