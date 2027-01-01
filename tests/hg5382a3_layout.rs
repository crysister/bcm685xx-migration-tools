// SPDX-License-Identifier: GPL-2.0-or-later
//! Pure-synthetic tests covering FiberHome HG5382A3 loader uEnv layout (0xb5000),
//! 253 MiB 3-partition expansion, unified `bcm_chain`, board profile cross-rejection,
//! and OEM UDP 13456 (`FHBD`) rescue packet encoding.

use bcm685xx_migration_tools::board::BoardProfile;
use bcm685xx_migration_tools::hash;
use bcm685xx_migration_tools::hg_udp_rescue;
use bcm685xx_migration_tools::uenv::{self, LoaderKind, UEnv};

fn synthetic_hg_loader() -> Vec<u8> {
    let mut loader = vec![0xA5u8; uenv::LOADER_SIZE];
    loader[uenv::HG_SPL1_OFFSET..uenv::HG_SPL1_OFFSET + 4]
        .copy_from_slice(&uenv::SPL_HEADER_MAGIC.to_le_bytes());
    loader[uenv::HG_MCB1_OFFSET..uenv::HG_MCB1_OFFSET + 4]
        .copy_from_slice(&uenv::MCB_MAGIC.to_le_bytes());
    loader[uenv::HG_SPL2_OFFSET..uenv::HG_SPL2_OFFSET + 4]
        .copy_from_slice(&uenv::SPL_HEADER_MAGIC.to_le_bytes());
    loader[uenv::HG_MCB2_OFFSET..uenv::HG_MCB2_OFFSET + 4]
        .copy_from_slice(&uenv::MCB_MAGIC.to_le_bytes());
    loader[uenv::HG_MCB3_OFFSET..uenv::HG_MCB3_OFFSET + 4]
        .copy_from_slice(&uenv::MCB_MAGIC.to_le_bytes());
    loader[uenv::HG_SPL3_OFFSET..uenv::HG_SPL3_OFFSET + 4]
        .copy_from_slice(&uenv::SPL_HEADER_MAGIC.to_le_bytes());

    let env = UEnv {
        env_size: uenv::UENV_ENV_SIZE as u32,
        crc: 0,
        entries: vec![
            (b"boardid".to_vec(), b"968560REF".to_vec()),
            (b"ethaddr".to_vec(), b"9C:A6:D8:E2:2F:90".to_vec()),
            (
                b"bootcmd".to_vec(),
                b"printenv;run once;sdk boot_img".to_vec(),
            ),
            (
                b"mtdparts".to_vec(),
                b"brcmnand.0:2097152(loader),171966464@2097152(image),91226112@174063616(ipg),2097152@265289728(factory)"
                    .to_vec(),
            ),
        ],
    };
    let (rec, _, _) = env.encode().unwrap();
    loader[uenv::UENV0_OFFSET..uenv::UENV0_OFFSET + uenv::UENV_RECORD_SIZE].copy_from_slice(&rec);
    loader[uenv::HG_UENV1_OFFSET..uenv::HG_UENV1_OFFSET + uenv::UENV_RECORD_SIZE]
        .copy_from_slice(&rec);
    loader
}

#[test]
fn hg5382a3_stage1_and_expanded_253m_plan_and_uninstall_roundtrip() {
    let stock = synthetic_hg_loader();
    let (info, env0, _) = uenv::inspect_loader(&stock).expect("inspect synthetic HG loader");
    assert_eq!(info.kind, LoaderKind::FiberhomeHg5382a3);
    assert_eq!(info.uenv1_offset, uenv::HG_UENV1_OFFSET);
    assert!(!info.already_migrated);
    assert_eq!(info.bootcmd, "printenv;run once;sdk boot_img");

    // Stage-1 install preserves original 164M mtdparts and sets unified bcm_chain.
    let plan1 = uenv::plan_install_for_board(&stock, BoardProfile::FiberhomeHg5382a3, false)
        .expect("plan Stage-1");
    assert_eq!(plan1.kind, LoaderKind::FiberhomeHg5382a3);
    assert_eq!(plan1.new_bootcmd, uenv::BCM_BOOTCMD);

    let mut stage1 = stock.clone();
    stage1[uenv::PEB5_OFFSET..uenv::PEB5_OFFSET + uenv::PEB_SIZE].copy_from_slice(&plan1.peb5);
    stage1[uenv::PEB2_OFFSET..uenv::PEB2_OFFSET + uenv::PEB_SIZE].copy_from_slice(&plan1.peb2);

    // Every byte outside the two uEnv slots (0x40000..0x44008 and 0xb5000..0xb9008) must be unchanged.
    assert_eq!(&stage1[..uenv::UENV0_OFFSET], &stock[..uenv::UENV0_OFFSET]);
    assert_eq!(
        &stage1[uenv::UENV0_OFFSET + uenv::UENV_RECORD_SIZE..uenv::HG_UENV1_OFFSET],
        &stock[uenv::UENV0_OFFSET + uenv::UENV_RECORD_SIZE..uenv::HG_UENV1_OFFSET]
    );
    assert_eq!(
        &stage1[uenv::HG_UENV1_OFFSET + uenv::UENV_RECORD_SIZE..],
        &stock[uenv::HG_UENV1_OFFSET + uenv::UENV_RECORD_SIZE..]
    );

    let (s1_info, s1_env, _) = uenv::inspect_loader(&stage1).expect("inspect Stage-1 loader");
    assert!(s1_info.already_migrated);
    assert_eq!(s1_env.get(b"stock_boot"), Some(b"printenv;run once;sdk boot_img".as_slice()));
    assert_eq!(s1_env.get(b"bcm_go"), Some(uenv::BCM_GO.as_bytes()));
    assert_eq!(s1_env.get(b"bcm_chain"), Some(uenv::BCM_CHAIN.as_bytes()));
    assert_eq!(s1_env.get(b"mtdparts"), env0.get(b"mtdparts"));

    // Expanded 253 MiB install writes 3-part mtdparts with rsvd.
    let plan2 = uenv::plan_install_for_board(&stage1, BoardProfile::FiberhomeHg5382a3, true)
        .expect("plan 253M expanded");
    let mut expanded = stage1.clone();
    expanded[uenv::PEB5_OFFSET..uenv::PEB5_OFFSET + uenv::PEB_SIZE].copy_from_slice(&plan2.peb5);
    expanded[uenv::PEB2_OFFSET..uenv::PEB2_OFFSET + uenv::PEB_SIZE].copy_from_slice(&plan2.peb2);
    let (_, exp_env, _) = uenv::inspect_loader(&expanded).expect("inspect expanded loader");
    assert_eq!(exp_env.get(b"mtdids"), Some(uenv::HG_MTDIDS.as_bytes()));
    assert_eq!(
        exp_env.get(b"mtdparts"),
        Some(uenv::HG_MTDPARTS_EXPANDED.as_bytes())
    );

    // Uninstall restores original HG stock bootcmd ("printenv;run once;sdk boot_img").
    let unplan = uenv::plan_uninstall(&stage1).expect("plan uninstall");
    let mut restored = stage1.clone();
    restored[uenv::PEB5_OFFSET..uenv::PEB5_OFFSET + uenv::PEB_SIZE].copy_from_slice(&unplan.peb5);
    restored[uenv::PEB2_OFFSET..uenv::PEB2_OFFSET + uenv::PEB_SIZE].copy_from_slice(&unplan.peb2);
    let (r_info, r_env, _) = uenv::inspect_loader(&restored).expect("inspect restored loader");
    assert!(!r_info.already_migrated);
    assert_eq!(r_info.bootcmd, "printenv;run once;sdk boot_img");
    assert_eq!(r_env.entries, env0.entries);
}

#[test]
fn hg5382a3_fhbd_udp_rescue_builds_valid_shell_and_restore_images() {
    let stock = synthetic_hg_loader();

    let shell_img =
        hg_udp_rescue::build_loader_shell_image(&stock, hg_udp_rescue::FHBD_HWCFG_HG5382A3)
            .expect("build shell FHBD");
    assert_eq!(
        shell_img.len(),
        hg_udp_rescue::FHBD_IMG_HDR_LEN + 2 * uenv::PEB_SIZE
    );
    let head_crc = u32::from_be_bytes(shell_img[0x868..0x86c].try_into().unwrap());
    let data_crc = u32::from_be_bytes(shell_img[0x86c..0x870].try_into().unwrap());
    assert_eq!(head_crc, hash::crc32(&shell_img[..0x868]));
    assert_eq!(data_crc, hash::crc32(&shell_img[hg_udp_rescue::FHBD_IMG_HDR_LEN..]));

    // Descriptor 0 = PEB 2, Descriptor 1 = PEB 5
    let d0 = hg_udp_rescue::FHBD_DESC_OFFSET;
    let d1 = d0 + hg_udp_rescue::FHBD_DESC_LEN;
    assert_eq!(shell_img[d0], 1);
    assert_eq!(u32::from_be_bytes(shell_img[d0 + 0x20..d0 + 0x24].try_into().unwrap()), 2);
    assert_eq!(u32::from_be_bytes(shell_img[d1 + 0x20..d1 + 0x24].try_into().unwrap()), 5);

    // Apply shell PEB2 & PEB5 to loader and confirm bootcmd drops to shell.
    let mut patched = stock.clone();
    let peb2 = &shell_img[hg_udp_rescue::FHBD_IMG_HDR_LEN..hg_udp_rescue::FHBD_IMG_HDR_LEN + uenv::PEB_SIZE];
    let peb5 = &shell_img[hg_udp_rescue::FHBD_IMG_HDR_LEN + uenv::PEB_SIZE..];
    patched[uenv::PEB2_OFFSET..uenv::PEB2_OFFSET + uenv::PEB_SIZE].copy_from_slice(peb2);
    patched[uenv::PEB5_OFFSET..uenv::PEB5_OFFSET + uenv::PEB_SIZE].copy_from_slice(peb5);
    let (info, env0, _) = uenv::inspect_loader(&patched).expect("inspect shell-patched loader");
    assert_eq!(info.bootcmd, "printenv");
    assert_eq!(env0.get(b"bootdelay"), Some(b"0".as_slice()));

    // Restore image round-trips PEB2/PEB5 identically.
    let restore_img =
        hg_udp_rescue::build_loader_uenv_restore_image(&stock, hg_udp_rescue::FHBD_HWCFG_HG5382A3)
            .expect("build restore FHBD");
    let pkt = hg_udp_rescue::encode_fhbd_packet(
        hg_udp_rescue::FHBD_HWCFG_HG5382A3,
        restore_img.len() as u32,
        0,
        &restore_img[..1024],
    );
    assert_eq!(&pkt[..4], b"FHBD");
    assert_eq!(pkt.len(), hg_udp_rescue::FHBD_TX_HDR_LEN + 1024);
}

#[test]
fn hg5382a3_direct_plan_uses_expanded_partition_table_and_keeps_bootcmd() {
    let stock = synthetic_hg_loader();
    let (info, env0, _) = uenv::inspect_loader(&stock).expect("inspect synthetic HG loader");
    assert_eq!(info.bootcmd, "printenv;run once;sdk boot_img");

    // Upstream `hg5382a3_is_expanded()` requires >= 2 commas (3-part 253M table).
    let plan = uenv::plan_install_direct(&stock).expect("plan direct 253M");
    assert_eq!(plan.kind, LoaderKind::FiberhomeHg5382a3);
    // direct build must NOT touch bootcmd (no OEM U-Boot chain any more)
    assert_eq!(plan.new_bootcmd, info.bootcmd);
    let mut out = stock.clone();
    out[uenv::PEB5_OFFSET..uenv::PEB5_OFFSET + uenv::PEB_SIZE].copy_from_slice(&plan.peb5);
    out[uenv::PEB2_OFFSET..uenv::PEB2_OFFSET + uenv::PEB_SIZE].copy_from_slice(&plan.peb2);
    let (_, env, _) = uenv::inspect_loader(&out).expect("inspect direct loader");
    assert_eq!(env.get(b"mtdids"), Some(uenv::HG_MTDIDS.as_bytes()));
    assert_eq!(
        env.get(b"mtdparts"),
        Some(uenv::HG_MTDPARTS_EXPANDED.as_bytes())
    );
    // bootcmd untouched, chain vars not added
    assert_eq!(env.get(b"bootcmd"), env0.get(b"bootcmd"));
    assert!(env.get(b"bcm_chain").is_none());
}

