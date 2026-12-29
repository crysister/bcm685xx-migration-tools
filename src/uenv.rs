// SPDX-License-Identifier: GPL-2.0-or-later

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
pub const UENV1_OFFSET: usize = 0x0a_f000;
pub const UENV1_REL_IN_PEB5: usize = UENV1_OFFSET - PEB5_OFFSET; // 0x0f000

pub const MCB_MAGIC: u32 = 0x00cb_00cb;
pub const SPL_HEADER_MAGIC: u32 = 0x0002_ce92;

pub const MCB1_OFFSET: usize = 0x04_5000;
pub const SPL2_OFFSET: usize = 0x04_b000;
pub const MCB2_OFFSET: usize = 0x0a_9000;
pub const MCB3_OFFSET: usize = 0x0b_4000;
pub const SPL3_OFFSET: usize = 0x0b_a000;

pub const TEWA_REDUND_ENV_SIZE: usize = 0x4000;

// FiberHome HG5382A3 (boardid=968560REF) loader layout (verified on live mtd1 & OEM U-Boot):
//   uEnv copy 0: PEB 2 @ 0x040000 (rel 0x00000)
//   uEnv copy 1: PEB 5 @ 0x0b5000 (rel 0x15000) -- NOT 0x0af000 like TEWA!
//   env_boot_magic in stock uEnv is literally "16384@0x40000,0xb5000".
pub const HG_UENV0_OFFSET: usize = 0x04_0000;
pub const HG_UENV1_OFFSET: usize = 0x0b_5000;
pub const HG_UENV1_REL_IN_PEB5: usize = HG_UENV1_OFFSET - PEB5_OFFSET; // 0x15000

// Chain loader for HG5382A3:
//  - Uses NO `mw` command (OEM HG U-Boot lacks `mw`), and NEVER calls `saveenv`
//    (avoids repeated erase of PEB 5 which holds running bootloader code).
//  - Reads `tewa_mode` (4-byte LE value in UBI volume) via `ubi read` and compares
//    the mapped word in RAM using `itest.l *<addr> == <val>` (verified on OEM itest).
//  - tewa_mode == 0x53544f4b ("STOK") -> boot stock (`stock_boot`) permanently.
//  - Otherwise chain-load our U-Boot from `tewa_uboot` at 0x06000000; on any failure
//    fall back to stock_boot.
pub const HG_UBOOT_LOAD_ADDR: &str = "0x06000000";
pub const HG_STOCK_BOOTCMD: &str = "run once;sdk boot_img";
pub const HG_CHAIN: &str =
    "ubi part image;ubi read 0x02000000 hg5382a3_mode;if itest.l *0x02000000 == 0x53544f4b;then run stock_boot;else run hg5382a3_go;fi";
pub const HG_GO: &str =
    "if ubi read 0x06000000 hg5382a3_uboot;then go 0x06000000;fi;run stock_boot";
pub const HG_BOOTCMD: &str = "run hg5382a3_chain";
/// TEWA-1108V-style single-UBI partition layout: loader 2 MiB + image 253 MiB.
/// The stock TPL reads `mtdparts` from uEnv to derive the image scan range.
///
/// **Important (Plan A / OEM U-Boot stay-in-chain trick)**: the stock OEM U-Boot
/// rebuilds `mtdparts` from its hard-coded 4-partition template (`image` 164 MiB)
/// whenever the existing `mtdparts` has <= 1 comma (<= 2 partitions).  Keeping a
/// third dummy partition (`rsvd`, the reserved last 1 MiB with BBT) makes the
/// comma count 2, so OEM U-Boot's builder early-returns and keeps THIS layout;
/// its `ubi part image` view then has 2024 PEBs instead of 1312.
pub const HG_MTDIDS: &str = "nand0=brcmnand.0";
pub const HG_MTDPARTS: &str =
    "brcmnand.0:2097152(loader),265289728@2097152(image),1048576@267386880(rsvd)";

pub fn hg_uenv_layout_offsets() -> (usize, usize) {
    (HG_UENV0_OFFSET, HG_UENV1_OFFSET)
}

/// Returns Some(env_boot_magic string) if this loader advertises a custom uEnv
/// placement (HG uses `16384@0x40000,0xb5000`), or None for TEWA layout.
fn detect_uenv_offsets(loader: &[u8]) -> (usize, usize) {
    // Parse uEnv0 @ 0x40000 without sibling checks to read env_boot_magic.
    if let Ok(env0) = UEnv::parse(&loader[UENV0_OFFSET..UENV0_OFFSET + UENV_RECORD_SIZE]) {
        if let Some(raw) = env0.get(b"env_boot_magic") {
            let s = String::from_utf8_lossy(raw);
            if s.contains("@0x40000,0xb5000") {
                return (HG_UENV0_OFFSET, HG_UENV1_OFFSET);
            }
        }
    }
    // Also handle case where env0 was modified/corrupt but bytes at 0xb5000 look like uEnv:
    if loader.get(HG_UENV1_OFFSET..HG_UENV1_OFFSET + 4) == Some(&0x7545_6e76u32.to_le_bytes())
        && loader.get(UENV1_OFFSET..UENV1_OFFSET + 4) != Some(&0x7545_6e76u32.to_le_bytes())
    {
        return (HG_UENV0_OFFSET, HG_UENV1_OFFSET);
    }
    (UENV0_OFFSET, UENV1_OFFSET)
}

pub fn is_hg_layout(loader: &[u8]) -> bool {
    detect_uenv_offsets(loader) == (HG_UENV0_OFFSET, HG_UENV1_OFFSET)
}

pub const STOCK_BOOTCMD: &str = "run once;sdk boot_img";
pub const TEWA_BOOTCMD: &str = "run tewa_chain";
pub const TEWA_ONCE: &str =
    "mw.l 0x02000000 0 1;ubi write 0x02000000 tewa_mode 4;run stock_boot";
pub const TEWA_GO: &str =
    "if ubi read 0x01000000 tewa_uboot; then go 0x01000000; fi;run stock_boot";
pub const TEWA_CHK: &str =
    "if itest.l *0x02000000 == 0x53544f4b; then run stock_boot; else run tewa_go; fi";
pub const TEWA_CHAIN: &str = "ubi part image;mw.l 0x02000000 0 1;ubi read 0x02000000 tewa_mode 4;if itest.l *0x02000000 == 0x4f4e4345; then run tewa_once; else run tewa_chk; fi";

const TEWA_ENV_KEYS: &[&[u8]] = &[
    b"stock_boot",
    b"tewa_once",
    b"tewa_go",
    b"tewa_chk",
    b"tewa_chain",
    b"hg5382a3_once",
    b"hg5382a3_go",
    b"hg5382a3_chk",
    b"hg5382a3_chain",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UEnv {
    pub env_size: u32,
    pub crc: u32,
    pub entries: Vec<(Vec<u8>, Vec<u8>)>,
}

#[derive(Debug, Clone)]
pub struct LoaderCheck {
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
        total + 1 // trailing NUL completing `\0\0`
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
        // `payload` is already zero-initialized, so bytes [pos..UENV_DATA_SIZE] are 0x00,
        // yielding the terminating `\0\0` and zero-padded remainder.
        let crc = hash::crc32(&payload);
        let mut record = Vec::with_capacity(UENV_RECORD_SIZE);
        record.extend_from_slice(&UENV_MAGIC.to_le_bytes());
        record.extend_from_slice(&(UENV_ENV_SIZE as u32).to_le_bytes());
        record.extend_from_slice(&crc.to_le_bytes());
        record.extend_from_slice(&payload);
        debug_assert_eq!(record.len(), UENV_RECORD_SIZE);
        Ok((record, crc, active_len))
    }

    pub fn apply_tewa_chain(&mut self) -> Result<(), String> {
        self.set(b"bootcmd", TEWA_BOOTCMD.as_bytes())?;
        self.set(b"stock_boot", STOCK_BOOTCMD.as_bytes())?;
        self.set(b"tewa_once", TEWA_ONCE.as_bytes())?;
        self.set(b"tewa_go", TEWA_GO.as_bytes())?;
        self.set(b"tewa_chk", TEWA_CHK.as_bytes())?;
        self.set(b"tewa_chain", TEWA_CHAIN.as_bytes())?;
        Ok(())
    }

    pub fn remove_tewa_chain(&mut self) -> Result<(), String> {
        let restore_cmd = self
            .get(b"stock_boot")
            .filter(|v| !v.is_empty())
            .map(<[u8]>::to_vec)
            .unwrap_or_else(|| STOCK_BOOTCMD.as_bytes().to_vec());
        self.set(b"bootcmd", &restore_cmd)?;
        for key in TEWA_ENV_KEYS {
            self.remove(key);
        }
        Ok(())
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

pub fn verify_sibling_magics(loader: &[u8]) -> Result<(), String> {
    verify_sibling_magics_at(loader, detect_uenv_offsets(loader))
}

fn verify_sibling_magics_at(
    loader: &[u8],
    (off0, off1): (usize, usize),
) -> Result<(), String> {
    if loader.len() != LOADER_SIZE {
        return Err(format!(
            "Unexpected loader size {} (0x{:x}); expected {LOADER_SIZE} (0x{LOADER_SIZE:x})",
            loader.len(),
            loader.len()
        ));
    }
    if off0 != UENV0_OFFSET || off1 >= LOADER_SIZE || off1 + UENV_RECORD_SIZE > LOADER_SIZE {
        return Err(format!("Unsupported uEnv offsets 0x{off0:x}, 0x{off1:x}"));
    }
    let checks: Vec<(&str, usize, u32)> = if off1 == HG_UENV1_OFFSET {
        // HG5382A3 layout: verify SPL1, MCB1, SPL2, MCB2 (before uEnv1), MCB3, SPL3.
        vec![
            ("SPL1", 0x00000, SPL_HEADER_MAGIC),
            ("MCB1", 0x45000, MCB_MAGIC),
            ("SPL2", 0x4a000, SPL_HEADER_MAGIC),
            ("MCB2", 0xb0000, MCB_MAGIC),
            ("MCB3", 0xba000, MCB_MAGIC),
            ("SPL3", 0xbf000, SPL_HEADER_MAGIC),
        ]
    } else {
        vec![
            ("MCB1", MCB1_OFFSET, MCB_MAGIC),
            ("SPL2", SPL2_OFFSET, SPL_HEADER_MAGIC),
            ("MCB2", MCB2_OFFSET, MCB_MAGIC),
            ("MCB3", MCB3_OFFSET, MCB_MAGIC),
            ("SPL3", SPL3_OFFSET, SPL_HEADER_MAGIC),
        ]
    };
    for (name, offset, expected) in checks {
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

pub fn inspect_loader(loader: &[u8]) -> Result<(LoaderCheck, UEnv, UEnv), String> {
    let (off0, off1) = detect_uenv_offsets(loader);
    verify_sibling_magics_at(loader, (off0, off1))?;
    let env0 = UEnv::parse(&loader[off0..off0 + UENV_RECORD_SIZE])
        .map_err(|e| format!("uEnv copy 0 (@ 0x{off0:06x}): {e}"))?;
    let env1 = UEnv::parse(&loader[off1..off1 + UENV_RECORD_SIZE])
        .map_err(|e| format!("uEnv copy 1 (@ 0x{off1:06x}): {e}"))?;
    let bootcmd = env0.get_lossy(b"bootcmd").unwrap_or_default();
    let already_migrated = (bootcmd == TEWA_BOOTCMD
        && env0.get(b"tewa_chain").is_some()
        && env0.get(b"tewa_go").is_some())
        || (bootcmd == HG_BOOTCMD
            && env0.get(b"hg5382a3_chain").is_some()
            && env0.get(b"hg5382a3_go").is_some());
    let check = LoaderCheck {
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

fn build_patch_plan(
    loader: &[u8],
    env0: &UEnv,
    env1: &UEnv,
    mut patched: UEnv,
) -> Result<LoaderPatchPlan, String> {
    let old_bootcmd = env0.get_lossy(b"bootcmd").unwrap_or_default();
    let new_bootcmd = patched.get_lossy(b"bootcmd").unwrap_or_default();
    let (encoded, new_crc, new_active_bytes) = patched.encode()?;
    patched.crc = new_crc;

    // Re-parse our own encoded record before touching flash.
    let reparsed = UEnv::parse(&encoded)
        .map_err(|e| format!("Internal error: re-parsing encoded uEnv failed: {e}"))?;
    if reparsed.crc != new_crc || reparsed.entries != patched.entries {
        return Err("Internal error: encoded uEnv round-trip mismatch".to_string());
    }

    let (off0, off1) = detect_uenv_offsets(loader);
    let rel1 = off1.checked_sub(PEB5_OFFSET).ok_or("uEnv1 is not inside PEB 5")?;
    if off0 < PEB2_OFFSET || off0 + UENV_RECORD_SIZE > PEB2_OFFSET + PEB_SIZE {
        return Err("uEnv0 does not fit inside PEB 2".to_string());
    }
    if rel1 + UENV_RECORD_SIZE > PEB_SIZE {
        return Err("uEnv1 record does not fit inside PEB 5".to_string());
    }
    let rel0 = off0 - PEB2_OFFSET;

    let mut peb5 = loader[PEB5_OFFSET..PEB5_OFFSET + PEB_SIZE].to_vec();
    peb5[rel1..rel1 + UENV_RECORD_SIZE].copy_from_slice(&encoded);

    let mut peb2 = loader[PEB2_OFFSET..PEB2_OFFSET + PEB_SIZE].to_vec();
    peb2[rel0..rel0 + UENV_RECORD_SIZE].copy_from_slice(&encoded);

    // Verify ALL non-uEnv bytes in PEB 2 and PEB 5 are untouched byte-for-byte.
    let mut diff_peb2 = peb2.clone();
    diff_peb2[rel0..rel0 + UENV_RECORD_SIZE]
        .copy_from_slice(&loader[off0..off0 + UENV_RECORD_SIZE]);
    if diff_peb2 != loader[PEB2_OFFSET..PEB2_OFFSET + PEB_SIZE] {
        return Err("Internal error: PEB 2 non-uEnv bytes modified".to_string());
    }
    let mut diff_peb5 = peb5.clone();
    diff_peb5[rel1..rel1 + UENV_RECORD_SIZE]
        .copy_from_slice(&loader[off1..off1 + UENV_RECORD_SIZE]);
    if diff_peb5 != loader[PEB5_OFFSET..PEB5_OFFSET + PEB_SIZE] {
        return Err("Internal error: PEB 5 non-uEnv bytes modified".to_string());
    }

    // Verify sibling magics in the candidate PEBs themselves.
    let mut candidate = loader.to_vec();
    candidate[PEB5_OFFSET..PEB5_OFFSET + PEB_SIZE].copy_from_slice(&peb5);
    candidate[PEB2_OFFSET..PEB2_OFFSET + PEB_SIZE].copy_from_slice(&peb2);
    verify_sibling_magics(&candidate)?;

    Ok(LoaderPatchPlan {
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

pub fn apply_hg_chain(env: &mut UEnv) -> Result<(), String> {
    apply_hg_chain_keep_mtdparts(env)?;
    // TEWA-1108V-style partition layout (loader 2 MiB + image 253 MiB + rsvd 1 MiB):
    // the trailing `rsvd` partition keeps the comma count at 2 (>1) so the OEM
    // U-Boot's hard-coded mtdparts rebuild (0x100a1c0) early-returns and uses
    // this layout (2024 PEB image view) instead of rebuilding 164 MiB/1312 PEB.
    // The stock TPL reads mtdparts from uEnv to bound its UBI image scan.
    env.set(b"mtdids", HG_MTDIDS.as_bytes())?;
    env.set(b"mtdparts", HG_MTDPARTS.as_bytes())?;
    Ok(())
}

/// Same chain variables as `apply_hg_chain`, but leaves `mtdparts`/`mtdids`
/// untouched.  Used for the two-stage install: while the OEM system (image
/// 164 MiB) is still on flash, the stock TPL must keep scanning only 164 MiB;
/// the 253 MiB layout is written later from the new U-Boot once the `ipg` and
/// raw `factory` regions have been erased.
pub fn apply_hg_chain_keep_mtdparts(env: &mut UEnv) -> Result<(), String> {
    env.set(b"bootcmd", HG_BOOTCMD.as_bytes())?;
    env.set(b"stock_boot", HG_STOCK_BOOTCMD.as_bytes())?;
    env.set(b"hg5382a3_go", HG_GO.as_bytes())?;
    env.set(b"hg5382a3_chain", HG_CHAIN.as_bytes())?;
    Ok(())
}

/// Stage-1 loader plan: chain to the new U-Boot but keep the stock mtdparts
/// (image 164 MiB) so the OEM TPL still attaches the existing UBI cleanly.
pub fn plan_install_stage1(loader: &[u8]) -> Result<LoaderPatchPlan, String> {
    let (_check, env0, env1) = inspect_loader(loader)?;
    let mut patched = env0.clone();
    if is_hg_layout(loader) {
        apply_hg_chain_keep_mtdparts(&mut patched)?;
    } else {
        return Err("Stage-1 install requires the HG5382A3 loader layout".into());
    }
    build_patch_plan(loader, &env0, &env1, patched)
}

/// Produces the *final* loader image (253 MiB image partition) from a loader
/// image.  Used in stage 2 from U-Boot after erasing the ipg/factory regions.
pub fn plan_final_loader(loader: &[u8]) -> Result<(Vec<u8>, LoaderPatchPlan), String> {
    let (_check, env0, env1) = inspect_loader(loader)?;
    let mut patched = env0.clone();
    if is_hg_layout(loader) {
        apply_hg_chain(&mut patched)?;
    } else {
        return Err("Final loader requires the HG5382A3 loader layout".into());
    }
    let plan = build_patch_plan(loader, &env0, &env1, patched)?;
    // Compose the full 2 MiB loader image: PEB5 (with uEnv1) and PEB2 (with uEnv0).
    let mut out = loader.to_vec();
    out[PEB5_OFFSET..PEB5_OFFSET + PEB_SIZE].copy_from_slice(&plan.peb5);
    out[PEB2_OFFSET..PEB2_OFFSET + PEB_SIZE].copy_from_slice(&plan.peb2);
    Ok((out, plan))
}

/// Rewrites an already-migrated HG5382A3 uEnv chain from the legacy `tewa_*`
/// names to the board-specific `hg5382a3_*` names (U-Boot now uses
/// CONFIG_BCM685XX_NAME_PREFIX="hg5382a3").
pub fn plan_rename_hg_names(loader: &[u8]) -> Result<LoaderPatchPlan, String> {
    let (_check, env0, env1) = inspect_loader(loader)?;
    let mut patched = env0.clone();
    if let Some(v) = env0.get(b"tewa_chain") {
        let mut s = String::from_utf8_lossy(v).into_owned();
        s = s.replace("tewa_mode", "hg5382a3_mode").replace("tewa_uboot", "hg5382a3_uboot")
             .replace("tewa_go", "hg5382a3_go").replace("tewa_chk", "hg5382a3_chk");
        patched.remove(b"tewa_chain");
        patched.set(b"hg5382a3_chain", s.as_bytes())?;
    }
    if let Some(v) = env0.get(b"tewa_go") {
        let mut s = String::from_utf8_lossy(v).into_owned();
        s = s.replace("tewa_mode", "hg5382a3_mode").replace("tewa_uboot", "hg5382a3_uboot");
        patched.remove(b"tewa_go");
        patched.set(b"hg5382a3_go", s.as_bytes())?;
    }
    if let Some(v) = env0.get(b"tewa_chk") {
        let s = String::from_utf8_lossy(v).into_owned();
        patched.remove(b"tewa_chk");
        patched.set(b"hg5382a3_chk", s.as_bytes())?;
    }
    if let Some(v) = env0.get(b"tewa_once") {
        let s = String::from_utf8_lossy(v).into_owned()
            .replace("tewa_mode", "hg5382a3_mode");
        patched.remove(b"tewa_once");
        patched.set(b"hg5382a3_once", s.as_bytes())?;
    }
    if let Some(bc) = env0.get_lossy(b"bootcmd") {
        let nb = bc.replace("tewa_chain", "hg5382a3_chain");
        if nb != bc {
            patched.set(b"bootcmd", nb.as_bytes())?;
        }
    }
    build_patch_plan(loader, &env0, &env1, patched)
}

pub fn plan_install(loader: &[u8]) -> Result<LoaderPatchPlan, String> {
    let (_check, env0, env1) = inspect_loader(loader)?;
    let mut patched = env0.clone();
    if is_hg_layout(loader) {
        apply_hg_chain(&mut patched)?;
    } else {
        patched.apply_tewa_chain()?;
    }
    build_patch_plan(loader, &env0, &env1, patched)
}

pub fn plan_uninstall(loader: &[u8]) -> Result<LoaderPatchPlan, String> {
    let (_check, env0, env1) = inspect_loader(loader)?;
    let mut patched = env0.clone();
    patched.remove_tewa_chain()?;
    build_patch_plan(loader, &env0, &env1, patched)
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

/// Builds a standard U-Boot `CONFIG_ENV_REDUNDANT` image (`CONFIG_ENV_SIZE = 0x4000`).
/// Layout: `[0..4]` IEEE CRC32 LE over `[5..0x4000)`, `[4]` flags, `[5..0x4000]` NUL-separated entries + `\0\0` + zero pad.
pub fn encode_redundant_env(
    stock_env: &UEnv,
    flags: u8,
    names: &crate::ubi::PersistNames,
) -> Result<Vec<u8>, String> {
    let pref = names.prefix.as_str();
    let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    if let Some(ethaddr) = stock_env.get(b"ethaddr") {
        let clean = strip_trailing_newlines(ethaddr);
        if !clean.is_empty() {
            entries.push((b"ethaddr".to_vec(), clean.to_vec()));
        }
    }
    entries.push((b"bootcmd".to_vec(), format!("{pref}_boot").into_bytes()));
    entries.push((b"httpd_dhcp".to_vec(), b"1".to_vec()));
    entries.push((b"httpd_dhcp_end".to_vec(), b"192.168.1.199".to_vec()));
    entries.push((b"httpd_dhcp_start".to_vec(), b"192.168.1.100".to_vec()));
    entries.push((b"ipaddr".to_vec(), b"192.168.1.1".to_vec()));
    let hg = stock_env.get(b"boardid") == Some(b"968560REF" as &[u8])
        || stock_env.get(b"env_boot_magic").map(|v| v.windows(7).any(|w| w == b"0xb5000")).unwrap_or(false);
    entries.push((b"loadaddr".to_vec(), if hg { b"0x06000000".to_vec() } else { b"0x01000000".to_vec() }));
    entries.push((b"netmask".to_vec(), b"255.255.255.0".to_vec()));
    entries.push((
        format!("{pref}_boot_default").into_bytes(),
        if hg { b"openwrt".to_vec() } else { b"recovery".to_vec() },
    ));

    let mut buf = vec![0u8; TEWA_REDUND_ENV_SIZE];
    buf[4] = flags;
    let mut pos = 5usize;
    for (k, v) in entries {
        let needed = k.len() + 1 + v.len() + 1;
        if pos + needed + 1 > buf.len() {
            return Err("Redundant U-Boot env overflow".to_string());
        }
        buf[pos..pos + k.len()].copy_from_slice(&k);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_loader() -> Vec<u8> {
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

    #[test]
    fn preserves_raw_ethaddr_newline_and_siblings() {
        let orig = synthetic_loader();
        let plan = plan_install(&orig).unwrap();
        let patched_env = UEnv::parse(&plan.peb2[..UENV_RECORD_SIZE]).unwrap();
        assert_eq!(
            patched_env.get(b"ethaddr"),
            Some(b"02:00:00:00:00:01\n".as_slice())
        );
        assert_eq!(patched_env.get(b"bootcmd"), Some(TEWA_BOOTCMD.as_bytes()));
        assert_eq!(patched_env.get(b"tewa_chain"), Some(TEWA_CHAIN.as_bytes()));
        assert!(plan.new_active_bytes < UENV_MAX_ACTIVE_BYTES);
        assert_eq!(
            &plan.peb2[UENV_RECORD_SIZE..],
            &orig[PEB2_OFFSET + UENV_RECORD_SIZE..PEB2_OFFSET + PEB_SIZE]
        );
        assert_eq!(
            &plan.peb5[..UENV1_REL_IN_PEB5],
            &orig[PEB5_OFFSET..PEB5_OFFSET + UENV1_REL_IN_PEB5]
        );
        assert_eq!(
            &plan.peb5[UENV1_REL_IN_PEB5 + UENV_RECORD_SIZE..],
            &orig[PEB5_OFFSET + UENV1_REL_IN_PEB5 + UENV_RECORD_SIZE..PEB5_OFFSET + PEB_SIZE]
        );

        let redund = encode_redundant_env(&plan.base_env, 1, &crate::ubi::PersistNames::tewa()).unwrap();
        assert_eq!(redund.len(), TEWA_REDUND_ENV_SIZE);
        let stored = u32::from_le_bytes(redund[0..4].try_into().unwrap());
        assert_eq!(stored, hash::crc32(&redund[5..]));
        assert_eq!(redund[4], 1);
        let entries = parse_entries(&redund[5..]).unwrap();
        assert!(entries.contains(&(b"ethaddr".to_vec(), b"02:00:00:00:00:01".to_vec())));
        assert!(entries.contains(&(b"httpd_dhcp".to_vec(), b"1".to_vec())));
        assert!(entries.contains(&(b"tewa_boot_default".to_vec(), b"recovery".to_vec())));
    }

    #[test]
    fn rejects_env_exceeding_8184_bytes() {
        let env = UEnv {
            env_size: UENV_ENV_SIZE as u32,
            crc: 0,
            entries: vec![(b"big".to_vec(), vec![b'A'; 8200])],
        };
        assert!(env.encode().is_err());
    }

    #[test]
    fn rejects_corrupt_sibling_magic() {
        let mut loader = synthetic_loader();
        loader[MCB3_OFFSET] ^= 0xff;
        assert!(plan_install(&loader).is_err());
    }
}
