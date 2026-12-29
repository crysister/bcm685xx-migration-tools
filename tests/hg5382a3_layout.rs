use bcm685xx_migration_tools::uenv::{self, UEnv};

fn load_hg_loader() -> Vec<u8> {
    let p = "/home/luzze/HG5382A3/HG5382A3_backup_2026-12-24/raw/mtd1_loader.bin";
    std::fs::read(p).expect("read HG mtd1 backup")
}

#[test]
fn hg_layout_detected_and_plans_preserve_non_uenv_bytes() {
    let orig = load_hg_loader();
    assert!(uenv::is_hg_layout(&orig));

    let (check, env0, env1) = uenv::inspect_loader(&orig).expect("inspect HG loader");
    assert_eq!(check.copy0_crc, check.copy1_crc);
    assert!(check.copies_match);
    assert_eq!(check.bootcmd, "printenv;run once;sdk boot_img");

    let plan = uenv::plan_install(&orig).expect("plan_install HG");
    assert_eq!(plan.new_bootcmd, uenv::HG_BOOTCMD);
    assert_eq!(plan.peb2.len(), 0x20000);
    assert_eq!(plan.peb5.len(), 0x20000);

    // PEB2: only [0..0x4008] (uEnv record) may differ
    assert_eq!(&plan.peb2[0x4008..], &orig[0x40000 + 0x4008..0x60000]);
    // PEB5: uEnv1 at rel 0x15000 (0xb5000 - 0xa0000); rest MUST be identical
    let rel1 = 0xb5000 - 0xa0000;
    assert_eq!(&plan.peb5[..rel1], &orig[0xa0000..0xb5000]);
    assert_eq!(&plan.peb5[rel1 + 0x4008..], &orig[0xb5000 + 0x4008..0xc0000]);

    // Verify resulting full loader has all original siblings (incl. SPL2 @ 0x4a000, MCB2 @ 0xb0000)
    let mut full = orig.clone();
    full[0xa0000..0xc0000].copy_from_slice(&plan.peb5);
    full[0x40000..0x60000].copy_from_slice(&plan.peb2);
    uenv::verify_sibling_magics(&full).unwrap();
    let penv = UEnv::parse(&full[0xb5000..0xb5000 + 0x4008]).unwrap();
    assert_eq!(penv.get(b"hg5382a3_chain").unwrap(), uenv::HG_CHAIN.as_bytes());
    assert_eq!(penv.get(b"mtdparts").unwrap(), uenv::HG_MTDPARTS.as_bytes());
    assert_eq!(penv.get(b"mtdids").unwrap(), uenv::HG_MTDIDS.as_bytes());
    assert_eq!(penv.get(b"hg5382a3_go").unwrap(), uenv::HG_GO.as_bytes());
    assert!(!String::from_utf8_lossy(penv.get(b"hg5382a3_chain").unwrap()).contains("mw"));

    // Uninstall restores stock_boot ("run once;sdk boot_img" vs original "printenv;run once;sdk boot_img")
    let uplan = uenv::plan_uninstall(&full).expect("plan_uninstall HG");
    let uenv0 = UEnv::parse(&uplan.peb2[..0x4008]).unwrap();
    assert_eq!(uenv0.get(b"bootcmd").unwrap(), b"run once;sdk boot_img");
}

#[test]
fn stage1_keeps_stock_mtdparts_and_final_sets_253m() {
    let orig = include_bytes!("../../uboot_oem_loader_for_tests.bin").to_vec();
    // Stage 1: chain vars + bootcmd, mtdparts stays stock 164 MiB layout
    let plan = uenv::plan_install_stage1(&orig).expect("plan_install_stage1 HG");
    let p = UEnv::parse(&plan.peb2[..0x4008]).unwrap();
    assert_eq!(p.get(b"bootcmd").unwrap(), uenv::HG_BOOTCMD.as_bytes());
    assert_eq!(p.get(b"hg5382a3_chain").unwrap(), uenv::HG_CHAIN.as_bytes());
    let stock_mtdparts = "brcmnand.0:2097152(loader),171966464@2097152(image),91226112@174063616(ipg),2097152@265289728(factory)";
    assert_eq!(p.get(b"mtdparts").unwrap(), stock_mtdparts.as_bytes());

    // Final loader: same chain vars + 253 MiB mtdparts, full 2 MiB image
    let (out, fplan) = uenv::plan_final_loader(&orig).expect("plan_final_loader");
    assert_eq!(out.len(), 0x200000);
    assert_eq!(fplan.new_bootcmd, uenv::HG_BOOTCMD);
    let p2 = UEnv::parse(&out[0xb5000..0xb5000 + 0x4008]).unwrap();
    assert_eq!(p2.get(b"mtdparts").unwrap(), uenv::HG_MTDPARTS.as_bytes());
    assert_eq!(p2.get(b"mtdids").unwrap(), uenv::HG_MTDIDS.as_bytes());
    // Plan A: 3 partitions (2 commas) so OEM U-Boot's 0x100a1c0 early-returns
    // and keeps this 253 MiB layout instead of rebuilding the 164 MiB stock one.
    let mp = String::from_utf8_lossy(p2.get(b"mtdparts").unwrap()).into_owned();
    assert_eq!(mp.matches(',').count(), 2, "mtdparts must have 2 commas / 3 partitions");
    assert!(mp.contains("1048576@267386880(rsvd)"));
    assert!(mp.contains("265289728@2097152(image)"));
}
