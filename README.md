# bcm685xx-migration-tools

100% pure-source Rust solderless (no-disassembly) privileged migration utility
for stock **Broadcom BCM685xx** (`BCM68560_B1` / `BCM6856` family, ARM64 stock
Linux 4.19) optical gateways. Compiles to a single static `aarch64-unknown-linux-musl`
binary with **zero proprietary blobs, zero `.ko` modules, and zero prebuilt U-Boot images**.

## Features

- **Dual Mode UX**:
  - **Web Wizard (`--listen 0.0.0.0:3333`)**: Bilingual EN/ZH 3-step UI:
    1. Back up physical MTD partitions (`loader`, `image`; skips `gluebi` mirrors where `/sys/class/mtd/mtdN/type == "ubi"`) and stock UBI volumes (`bob`, `data`, `rootfs2`, `frwk2`, plus all other `ubi0_*` volumes) with streaming downloads and inline SHA-256 verification.
    2. Upload a custom `bcm685xx-uboot` binary (`u-boot.bin`), validate size (`64 KiB..1.2 MiB`), ARM64 unconditional `B` entry opcode, `"U-Boot "` banner, and embedded FDT (`0xd00dfeed`) matching BCM685xx (`brcm,bcm96856` / `brcm,bcm6856`), then execute Phase A (UBI) followed by Phase B (`loader` PEB 5 → PEB 2).
    3. Done / Rollback screen with pre-flash backup download, `POST /api/rollback`, and `POST /api/reboot`.
  - **CLI Mode**:
    - `--check` — inspect MTD geometry, `loader` `uEnv` CRCs & sibling magics, bad-block markers, and `ubi0` volumes (read-only).
    - `--dry-run [u-boot.bin]` — validate image & migration plan without modifying flash or UBI.
    - `--install <u-boot.bin>` — run full Phase A + Phase B migration (rebooting after 2 s unless `--no-reboot` is passed).
    - `--uninstall` — restore stock `bootcmd=run once;sdk boot_img` in `loader` PEB 5 then PEB 2.
    - `--no-reboot` — skip automatic reboot after `--install`.
    - `--listen <addr:port>` — override HTTP bind address (default `0.0.0.0:3333`).

## TEWA-1108V-style layout for FiberHome HG5382A3

`--install-hg <u-boot.bin> --openwrt <sysupgrade.itb> --factory <factory.bin>`
performs a clean rebuild:

1. Erases the OEM `ipg` (87 MiB UBI) and raw `factory` (2 MiB JFFS2) MTD
   partitions to 0xFF so the `image` UBI partition (DTS: `0x200000..0xff00000`,
   253 MiB) grows over them on the next boot without `ubiformat`.
2. Removes the OEM OS volumes `rootfs1`/`rootfs2`/`felix1`/`felix2`; the FLD
   boot chain (`metadata1/2`, `bootfs1/2`) is kept.
3. Creates `hg5382a3_uboot`, `hg5382a3_mode`, `hg5382a3_env`, `hg5382a3_env_r`,
   `owrt`, `factory`, and `rootfs_data` (all remaining PEBs, seeded with an
   embedded empty UBIFS image for the overlay).
4. Rewrites the loader uEnv (PEB 5 then PEB 2) to `bootcmd=run hg5382a3_chain`
   and the TEWA-style `mtdparts=brcmnand.0:2097152(loader),265289728@2097152(image),1048576@267386880(rsvd)`.
   The trailing dummy `rsvd` partition (reserved last 1 MiB, holds the NAND BBT)
   keeps the comma count at 2 (>1): the stock OEM U-Boot's hard-coded mtdparts
   rebuild (`0x100a1c0`) then early-returns instead of rebuilding the 164 MiB
   4-partition layout, so even the OEM U-Boot's `ubi part image` view is the
   full 253 MiB / 2024 PEBs (no 1312-PEB volume-table limit).

## Safety Guarantees

- **Strict UBI isolation (`vol_id >= 20`)**: stock volumes `0..18` are never modified, renamed, or deleted.
  - `tewa_uboot` (static, `max(10 * leb, ceil(len / leb) * leb)`): staged atomically as `tewa_uboot.new`, readback SHA-256 verified, and swapped via `UBI_IOCRNVOL` (reusing `vol_id=20` if free, otherwise free `vol_id >= 25`).
  - `tewa_mode` (`vol_id=21`, dynamic, 1 LEB): initialized to 4-byte LE `0x00000000` and readback verified.
  - `tewa_env` (`vol_id=22`) & `tewa_env_r` (`vol_id=23`, dynamic, 1 LEB each): seeded when newly created with redundant U-Boot env (`CONFIG_ENV_SIZE=0x4000`, `ethaddr` stripped of trailing `\n`, `httpd_dhcp=1`, `tewa_boot_default=recovery`).
- **Broadcom `uEnv` & Shared-PEB protection**:
  - Verifies magic `0x75456e76`, size `16384`, IEEE CRC32 over `[+0x0c..+0x4008)`, and active env `< 8184` bytes (preventing truncation by stock U-Boot's `16384 -> 8192` resize).
  - Preserves raw bytes verbatim (including `ethaddr`'s literal trailing `\n`).
  - Verifies sibling magics `MCB1` (`0x045000`), `SPL2` (`0x04b000`), `MCB2` (`0x0a9000`), `MCB3` (`0x0b4000`), and `SPL3` (`0x0ba000`) and guarantees all bytes outside `uEnv` slots are untouched byte-for-byte.
  - Saves and `fsync`s `/tmp/tewa1108v-loader-backup.bin` before erasing anything, runs `MEMGETBADBLOCK` on PEB 5 and PEB 2, and writes + 128 KiB readback-verifies **PEB 5 first, then PEB 2**.

## Build & Test

```sh
# Host unit tests
cargo test

# Static ARM64 router binary (runs on stock BCM685xx Linux 4.19 & ImmortalWrt)
cargo build --release --target aarch64-unknown-linux-musl
```

The resulting static binary is at:
`target/aarch64-unknown-linux-musl/release/bcm685xx-migration-tools`

## License

Licensed under the **GNU General Public License v2.0 or later** (`GPL-2.0-or-later`). See [LICENSE](LICENSE).
