// SPDX-License-Identifier: GPL-2.0-or-later

use crate::board::BoardProfile;
use crate::display::format_size;
use crate::dtb;
use crate::hash;

pub const MIN_UBOOT_SIZE: usize = 64 * 1024;
/// 1.2 MiB (1,258,291 bytes).
pub const MAX_UBOOT_SIZE: usize = (12 * 1024 * 1024) / 10;

pub const EXPECTED_COMPAT: &str = "brcm,bcm96856";
pub const EXPECTED_COMPATS: &[&str] = &[
    "brcm,bcm96856",
    "brcm,bcm6856",
    "brcm,bcm96858",
    "brcm,bcm6858",
    "brcm,bcm96855",
    "brcm,bcm6855",
    "sony,nsd-g3000t",
    "tianyi,tewa-1108v",
    "fiberhome,hg5382a3",
    "fh,hg5382a3",
];
pub const EXPECTED_MODEL_TOKENS: &[&str] = &["BCM685", "TEWA-1108V", "HG5382A3", "G3000T"];

#[derive(Debug, Clone)]
pub struct ValidatedImage {
    pub size: usize,
    pub sha256: String,
    pub banner: String,
    pub model: Option<String>,
    pub compatible: Vec<String>,
    pub text_base: u64,
}

fn find_banner(data: &[u8]) -> Option<String> {
    let needle = b"U-Boot ";
    let mut start = 0usize;
    let mut fallback: Option<String> = None;
    while let Some(rel) = data[start..].windows(needle.len()).position(|w| w == needle) {
        let pos = start + rel;
        let tail = &data[pos..data.len().min(pos + 96)];
        let end = tail
            .iter()
            .position(|&b| b == 0 || b == b'\n' || b == b'\r')
            .unwrap_or(tail.len());
        let slice = &tail[..end];
        if slice.len() >= needle.len() + 3
            && slice.iter().all(|&b| b.is_ascii_graphic() || b == b' ')
            && let Ok(text) = std::str::from_utf8(slice)
        {
            let trimmed = text.trim().to_string();
            // Prefer the real version banner (e.g. "U-Boot 2026.07 ...") over
            // incidental log/help strings that happen to contain "U-Boot ".
            if slice
                .get(needle.len())
                .is_some_and(|b| b.is_ascii_digit())
            {
                return Some(trimmed);
            }
            if fallback.is_none() {
                fallback = Some(trimmed);
            }
        }
        start = pos + needle.len();
    }
    fallback
}

fn validate_uboot_inner(
    data: &[u8],
    allowed_compats: &[&str],
    forbidden_compats: &[&str],
    allowed_models: &[&str],
    board_label: &str,
) -> Result<ValidatedImage, String> {
    if data.len() < MIN_UBOOT_SIZE || data.len() > MAX_UBOOT_SIZE {
        return Err(format!(
            "Invalid U-Boot size: {} ({} bytes); expected between {} and {} ({} bytes)",
            format_size(data.len() as u64),
            data.len(),
            format_size(MIN_UBOOT_SIZE as u64),
            format_size(MAX_UBOOT_SIZE as u64),
            MAX_UBOOT_SIZE,
        ));
    }

    let w0 = u32::from_le_bytes(data[0..4].try_into().expect("4 bytes"));
    if (w0 & 0xfc00_0000) != 0x1400_0000 {
        return Err(format!(
            "Image does not start with an ARM64 unconditional branch instruction (word0 = 0x{w0:08x})"
        ));
    }
    let text_base = u64::from_le_bytes(data[8..16].try_into().expect("8 bytes"));

    let banner = find_banner(data)
        .ok_or_else(|| "Image does not contain a valid \"U-Boot \" banner string".to_string())?;

    let mut matched = None;
    let mut seen_compats = Vec::new();
    for fdt in dtb::find_all(data) {
        let model = dtb::model(fdt).map(ToString::to_string);
        let compat: Vec<String> = dtb::compatible(fdt)
            .unwrap_or_default()
            .into_iter()
            .map(ToString::to_string)
            .collect();
        seen_compats.extend(compat.iter().cloned());
        if compat
            .iter()
            .any(|c| forbidden_compats.iter().any(|f| c == f))
        {
            return Err(format!(
                "Embedded FDT compatible [{}] belongs to a different board (target: {board_label}); refusing cross-board U-Boot image",
                compat.join(", ")
            ));
        }
        let has_compat = compat
            .iter()
            .any(|c| allowed_compats.iter().any(|e| c == e));
        let has_model = model
            .as_deref()
            .is_some_and(|m| allowed_models.iter().any(|tok| m.contains(tok)));
        if has_compat || has_model {
            matched = Some((model, compat));
            break;
        }
    }

    let (model, compatible) = matched.ok_or_else(|| {
        let expected = allowed_compats.join(" / ");
        if seen_compats.is_empty() {
            format!(
                "No embedded FDT (0xd00dfeed) matched {board_label} compatible ({expected}) or model token"
            )
        } else {
            format!(
                "Embedded FDT compatible [{}] does not match target board {board_label} (expected {expected}); refusing cross-board U-Boot image",
                seen_compats.join(", ")
            )
        }
    })?;

    Ok(ValidatedImage {
        size: data.len(),
        sha256: hash::sha256_hex(data),
        banner,
        model,
        compatible,
        text_base,
    })
}

/// Validates a U-Boot binary against any supported BCM685xx FDT.
pub fn validate_uboot(data: &[u8]) -> Result<ValidatedImage, String> {
    validate_uboot_inner(data, EXPECTED_COMPATS, &[], EXPECTED_MODEL_TOKENS, "BCM685xx")
}

/// Strictly validates a U-Boot binary against a specific target board so cross-board images
/// (e.g. TEWA-1108V on HG5382A3 or Sony G3000T, or non-PIE 0x01000000 U-Boot on HG5382A3)
/// are always rejected.
pub fn validate_uboot_for_board(data: &[u8], board: BoardProfile) -> Result<ValidatedImage, String> {
    let info = validate_uboot_inner(
        data,
        board.expected_compats(),
        board.forbidden_compats(),
        board.expected_model_tokens(),
        board.display_name(),
    )?;

    if board == BoardProfile::FiberhomeHg5382a3 && info.text_base == 0x0100_0000 {
        return Err(
            "Refusing U-Boot linked at 0x01000000 on HG5382A3 (collides with OEM U-Boot at 0x01000000); build with fiberhome_hg5382a3_defconfig (PIE 0x06000000)"
                .to_string(),
        );
    }
    Ok(info)
}



/// Detects a replacement `bootfs1` FIT (ATF + our U-Boot + fdt) and validates its shape.
///
/// A FIT used as bootfs1 must be a flattened device tree carrying /images/uboot and
/// /images/atf.  Returns `Ok(Some(sha256))` when `data` is such a FIT, `Ok(None)` when it
/// is not a FIT at all (i.e. a plain u-boot.bin), and `Err` for a malformed FIT.
pub fn detect_bootfs1_fit(data: &[u8]) -> Result<Option<String>, String> {
    if data.len() < 40 || data[..4] != [0xd0, 0x0d, 0xfe, 0xed] {
        return Ok(None);
    }
    let total = u32::from_be_bytes(data[4..8].try_into().expect("4 bytes")) as usize;
    if total < 40 || total > data.len() {
        return Err(format!(
            "Malformed FIT: header totalsize {total} does not fit in {} bytes",
            data.len()
        ));
    }
    let fit = &data[..total];
    if !dtb::is_bootfs1_fit(fit) {
        return Err(
            "FIT is missing /images/uboot or /images/atf - not a bootfs1 FIT (refusing)"
                .to_string(),
        );
    }
    Ok(Some(hash::sha256_hex(data)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dtb::fixture;

    fn synthetic_uboot(model: &str, compat: &[&str], text_base: u64) -> Vec<u8> {
        let mut img = vec![0u8; 128 * 1024];
        img[0..4].copy_from_slice(&0x1400_000au32.to_le_bytes());
        img[8..16].copy_from_slice(&text_base.to_le_bytes());
        let banner = b"U-Boot 2026.07\0";
        img[0x1000..0x1000 + banner.len()].copy_from_slice(banner);
        let fdt = fixture::blob(model, compat);
        img[0x4000..0x4000 + fdt.len()].copy_from_slice(&fdt);
        img
    }

    #[test]
    fn enforces_strict_per_board_fdt_and_loadaddr_compatibility() {
        let tewa = synthetic_uboot(
            "TEWA-1108V (Broadcom BCM68560_B1)",
            &["tianyi,tewa-1108v", "brcm,bcm96856", "brcm,bcm6856"],
            0x0600_0000,
        );
        let hg = synthetic_uboot(
            "FiberHome HG5382A3 (Broadcom BCM68560_B1)",
            &["fiberhome,hg5382a3", "brcm,bcm96856", "brcm,bcm6856"],
            0x0600_0000,
        );
        let hg_bad_base = synthetic_uboot(
            "FiberHome HG5382A3 (Broadcom BCM68560_B1)",
            &["fiberhome,hg5382a3", "brcm,bcm96856", "brcm,bcm6856"],
            0x0100_0000,
        );
        let g3000t = synthetic_uboot(
            "Sony NSD-G3000T (Broadcom BCM68580_B0)",
            &["sony,nsd-g3000t", "brcm,bcm96858", "brcm,bcm6858"],
            0x0100_0000,
        );

        assert!(validate_uboot_for_board(&tewa, BoardProfile::Tewa1108v).is_ok());
        assert!(validate_uboot_for_board(&tewa, BoardProfile::FiberhomeHg5382a3).is_err());
        assert!(validate_uboot_for_board(&tewa, BoardProfile::SonyG3000t).is_err());

        assert!(validate_uboot_for_board(&hg, BoardProfile::FiberhomeHg5382a3).is_ok());
        assert!(validate_uboot_for_board(&hg, BoardProfile::Tewa1108v).is_err());
        assert!(validate_uboot_for_board(&hg_bad_base, BoardProfile::FiberhomeHg5382a3).is_err());

        assert!(validate_uboot_for_board(&g3000t, BoardProfile::SonyG3000t).is_ok());
        assert!(validate_uboot_for_board(&g3000t, BoardProfile::Tewa1108v).is_err());

        // Prefer real "U-Boot 2026.07" banner over earlier incidental "U-Boot (lacks mw)" message.
        let mut with_log = hg.clone();
        let incidental = b"U-Boot (lacks mw); use stock-direct instead.\0";
        with_log[0x200..0x200 + incidental.len()].copy_from_slice(incidental);
        let validated = validate_uboot_for_board(&with_log, BoardProfile::FiberhomeHg5382a3).unwrap();
        assert_eq!(validated.banner, "U-Boot 2026.07");
    }

    #[test]
    fn detects_bootfs1_fit_by_images_nodes() {
        // Build a tiny FIT-like FDT: / { images { uboot {}; atf {}; } }
        fn be32(v: u32) -> [u8; 4] {
            v.to_be_bytes()
        }
        let mut strings = Vec::new();
        strings.extend_from_slice(b"#address-cells\0");
        let ac_off = 0u32;

        let mut st = Vec::new();
        st.extend_from_slice(&be32(1)); // BEGIN root
        st.extend_from_slice(&[0, 0, 0, 0]);
        // prop #address-cells = 1
        st.extend_from_slice(&be32(3));
        st.extend_from_slice(&be32(4));
        st.extend_from_slice(&be32(ac_off));
        st.extend_from_slice(&be32(1));
        // node images
        st.extend_from_slice(&be32(1));
        let name = b"images\0";
        st.extend_from_slice(name);
        while st.len() % 4 != 0 {
            st.push(0);
        }
        for child in [b"uboot\0".as_slice(), b"atf\0".as_slice()] {
            st.extend_from_slice(&be32(1));
            st.extend_from_slice(child);
            while st.len() % 4 != 0 {
                st.push(0);
            }
            st.extend_from_slice(&be32(2)); // END child
        }
        st.extend_from_slice(&be32(2)); // END images
        st.extend_from_slice(&be32(2)); // END root
        st.extend_from_slice(&be32(9)); // END

        let mem = [0u8; 16];
        let struct_off = 40 + mem.len();
        let strings_off = struct_off + st.len();
        let total = strings_off + strings.len();
        let mut dtb = Vec::new();
        dtb.extend_from_slice(&[0xd0, 0x0d, 0xfe, 0xed]);
        dtb.extend_from_slice(&be32(total as u32));
        dtb.extend_from_slice(&be32(struct_off as u32));
        dtb.extend_from_slice(&be32(strings_off as u32));
        dtb.extend_from_slice(&be32(40));
        dtb.extend_from_slice(&be32(17));
        dtb.extend_from_slice(&be32(16));
        dtb.extend_from_slice(&be32(0));
        dtb.extend_from_slice(&be32(strings.len() as u32));
        dtb.extend_from_slice(&be32(st.len() as u32));
        dtb.extend_from_slice(&mem);
        dtb.extend_from_slice(&st);
        dtb.extend_from_slice(&strings);

        let res = detect_bootfs1_fit(&dtb).expect("parse");
        assert!(res.is_some(), "FIT with images/uboot+atf accepted");

        // a plain u-boot.bin (ARM64 branch) -> Ok(None)
        let ub = vec![0x0au8; 128 * 1024];
        assert!(detect_bootfs1_fit(&ub).expect("plain uboot").is_none());

        // FIT without atf -> Err
        assert!(detect_bootfs1_fit(&dtb[..40]).is_err());
    }

    #[test]
    fn detects_real_bootfs1_fit_if_present() {
        let paths = [
            "/home/luzze/HG5382A3/replace-stock-uboot/bootfs1-direct.fit",
            "/home/luzze/HG5382A3/hg5382A3刷机-direct/bootfs1-direct.fit",
        ];
        let Some(d) = paths.iter().find_map(|p| std::fs::read(p).ok()) else {
            return;
        };
        assert!(detect_bootfs1_fit(&d).expect("real fit").is_some());
        // and a real os-upgrade FIT (openwrt.itb) must be rejected
        if let Ok(itb) = std::fs::read("/home/luzze/HG5382A3/hg5382A3刷机-direct/openwrt.itb") {
            assert!(detect_bootfs1_fit(&itb).is_err(), "openwrt.itb must be rejected");
        }
    }
}
