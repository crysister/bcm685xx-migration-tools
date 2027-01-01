<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
> 🌐 Language: **English** | [简体中文](README.zh-CN.md)

# bcm685xx-migration-tools

100% pure-source Rust solderless (no-disassembly) privileged migration & rescue utility
for stock **Broadcom BCM685xx** optical gateways:

- **Tianyi TEWA-1108V (`BCM68560_B1`)** — Broadcom U-Boot 2019.07 `loader` (`uEnv1@0xaf000`) + `image` UBI (stock Linux 4.19)
- **FiberHome HG5382A3 (`BCM68560_B1`, `968560REF`)** — Broadcom U-Boot 2019.07 `loader` (`uEnv1@0xb5000`) + `image`/`ipg`/`factory` MTDs (stock Linux 4.19), plus pure-Rust OEM UDP 13456 (`FHBD`) rescue client
- **Sony NSD-G3000T / MARINER (`BCM68580_B0`, `968580XREF`)** — Broadcom CFE + 19-MTD `SCFLMAPOK` layout (stock Linux 4.1.52)

Compiles to a single static `aarch64-unknown-linux-musl` binary targeting **ARMv8.0-A (`cortex-a53`, zero LSE instructions)** with **zero proprietary blobs, zero `.ko` modules, and zero prebuilt U-Boot/UBIFS images**.

## Unified Partition & UBI Layout

All three boards share one board-agnostic control/firmware volume convention:

| Volume | Type | Purpose |
|---|---|---|
| `uboot` (vol 20 on BCM68560) | static | Custom PIE U-Boot (`0x06000000` on BCM68560) |
| `uboot_mode` (vol 21 / `kfs_1`) | dynamic (4 B) | `0` = custom U-Boot, `STOK` (`0x53544f4b`) = OEM stock, `TRY1` (`0x54525931`) = one-shot trial |
| `uboot_env` / `uboot_env_r` | dynamic (16 KiB × 2) | Redundant U-Boot environment (`boot_default`, `boot_once`, `bcm_debug`, `bcm_egress_port`) |
| `owrt` (vol 24) | dynamic | OpenWrt `sysupgrade.itb` FIT image |
| `rootfs_data` (vol 25) | dynamic (empty) | Auto-formatted UBIFS overlay on first boot (2 PEBs reserved for Fastmap) |
| `factory` (vol 26) | static (64 KiB) | Unified board calibration (`bcm685xx-factory`) |

Legacy volume names (`tewa_*`, `hg5382a3_*`, `g3000t_*`) remain supported at runtime in U-Boot and `fw_env`.

## Features

- **Automatic Board Profile Detection (`--board tewa-1108v | fiberhome-hg5382a3 | sony-g3000t`)**:
  - Auto-detects `tewa-1108v`, `fiberhome-hg5382a3`, or `sony-g3000t` from `/proc/mtd` and Device Tree (`968560REF` / `fiberhome,hg5382a3`).
  - Enforces **strict per-board FDT & `_TEXT_BASE` validation** so cross-board `u-boot.bin` images are always rejected.
- **Web Wizard (`--listen 0.0.0.0:3333`)**: Bilingual EN/ZH 3-step backup, flash, and rollback UI.  Step 2 accepts a `bootfs1` FIT too (then also upload `factory.bin`): it switches to the direct-bootfs1 install (stage-1 on the stock `ipg` layout, full rebuild on the 253 MiB layout) instead of the chain-load path.
- **CLI Mode**:
  - `--board <tewa-1108v|fiberhome-hg5382a3|sony-g3000t>` — override board auto-detection.
  - `--check` — read-only inspection of MTDs, `loader`/`uEnv` or G3000T `mtd0`/`NVRAM_DATA`/`bootflag`/OTP, and UBI volumes.
  - `--dry-run [u-boot.bin|bootfs1-direct.fit] [--stage1 <stage1.bin>]` — validate images & migration plan without writing flash (a `bootfs1` FIT is recognised and checked against the `bootfs1` UBI volume instead of the loader uEnv).
  - `--install <u-boot.bin> [--stage1 <stage1.bin>] [--force-otp-unverified]` — install unified U-Boot (Web recovery + return-to-stock).
  - `--install-hg-stage1 <u-boot.bin> --openwrt <sysupgrade.itb> --factory <factory.bin> [--trial-once]` — (HG5382A3 OEM Linux) Stage-1 install keeping active `rootfs1`/`felix1` and stock 164 MiB `mtdparts`.
    If the first argument is a **`bootfs1` FIT** (a FIT carrying `/images/uboot` + `/images/atf`, e.g. `bootfs1-direct.fit`) it switches to the **direct-bootfs1** path: writes that FIT in place into the `bootfs1` UBI volume, removes standby stock OS volumes, writes the `factory` volume, creates the `uboot_mode`/`uboot_env`/`uboot_env_r` persistence volumes (boot_default=recovery so a reboot lands in the Web UI), and leaves the loader uEnv and `openwrt` untouched (reboot → direct U-Boot Web → one-click 安全重建 UBI, which also expands 164→253 MiB → upload openwrt.itb).
  - `--install-hg-full <u-boot.bin> --openwrt <sysupgrade.itb> --factory <factory.bin>` — (HG5382A3 OpenWrt/initramfs) clean 253 MiB 3-partition rebuild (`loader`, 253 MiB `image`, 1 MiB `rsvd`).
    With a **`bootfs1` FIT** as the first argument it does the direct-bootfs1 variant: writes `bootfs1`, erases `ipg`+`factory`, creates `owrt`/`factory`/`rootfs_data` plus `uboot_mode`/`uboot_env`/`uboot_env_r` (still no `uboot` volume - our U-Boot IS bootfs1) and sets the 253 MiB 3-partition `mtdparts` (same table as the U-Boot Web `安全重建 UBI` expansion).
  - `--gen-final-loader <in-loader.bin> <out-loader.bin>` — offline generator for the 253 MiB 3-part HG5382A3 `loader`.
  - `--boot-trial-once` / `--activate` / `--return-to-stock` — write `TRY1` / `0` / `STOK` cookie to `uboot_mode`.
  - `--rescue-hg-udp <shell|restore|probe> [--loader <2mib.bin>] [--target 192.168.1.1:13456] [--hwcfg 0x7d]` — offline PC rescue client for FiberHome HG5382A3 OEM U-Boot UDP 13456 (`FHBD` multi-pkg; rewrites ONLY `loader` PEB 2 & PEB 5, never touches SPL/MCB).
  - `--set-bootflag <slot1|slot2|try1|try2>` — (Sony G3000T) safely update `mtd12` bytes `7..9`.
  - `--uninstall` — restore stock boot path (`PEB 5 -> PEB 2` or G3000T rollback).
  - `--no-reboot` — skip automatic reboot after `--install*`.

## FiberHome HG5382A3 Quick-Start Guide (Stock -> Full 253 MiB ImmortalWrt)

1. **Connect Ethernet & Enable Telnet**:
   - Connect PC directly to **LAN2** (recommended; works in OEM U-Boot UDP rescue, custom U-Boot 2026.07, and OpenWrt) and set PC IP to `192.168.1.2/24` (or DHCP).
   - Enable stock Telnet (choose the method for your manufacturing batch / stock firmware):
     - **Older batch (manufactured before Oct 2025)**: use the router's 12-character uppercase MAC (without colons, printed on the bottom label):
       ```sh
       curl "http://192.168.1.1/cgi-bin/telnetenable.cgi?telnetenable=1&key=<12-CHAR-UPPERCASE-MAC>"
       ```
     - **Newer batch (manufactured from Oct 2025 onward)**: newer stock firmware blocks the `telnetenable.cgi` URL + MAC endpoint; enable Telnet via `/fh_tool/api` using either of the two Python tools below (same underlying mechanism):
       - **Option 1 (Recommended — install `fh_tool-cli` from PyPI, requires Python 3.8+)**:
         ```sh
         # 1. Install fh_tool-cli (or run directly via `uvx fh_tool-cli`)
         pip install fh_tool-cli

         # 2. Configure the ONT IP and 12-character uppercase MAC (without colons)
         fh-tool config set --ip 192.168.1.1 --mac <12-CHAR-UPPERCASE-MAC>

         # 3. Probe the /fh_tool/api port (defaults to 8080, falls back to 80) and enable Telnet
         fh-tool probe
         fh-tool telnet enable --confirm
         ```
         *(If `probe` detects port `80`, append `--fh-port 80`, e.g. `fh-tool telnet enable --fh-port 80 --confirm`. Project page: [PyPI - fh_tool-cli](https://pypi.org/project/fh_tool-cli/).)*
       - **Option 2 (Dependency-free single-file Python script)**: see the Right.com.cn community thread [【烽火光猫】单文件管理脚本：无密码读超密、开Telnet（免装依赖）](https://www.right.com.cn/forum/thread-8491525-1-1.html).
   - Log in via Telnet (`192.168.1.1:23`) and escalate to root (`<LAST6>` = last 6 uppercase hex digits of MAC):
     - Login: `admin` / `Fh@<LAST6>` (on China Mobile `CM` firmware this drops to `uid=1000` where `chmod`/`dd` return `Operation not permitted`)
     - Escalate: `su` -> password `hg2x0<LAST6>` -> verify `uid=0(root)`
2. **Transfer Tool & Run Web Wizard**:
   - Stock `/bin/curl` fails (`libssl.so.1.1` missing). Transfer `bcm685xx-migration-tools` to `/tmp/mig` via `/fhrom/bin/wget`, `tftp`, or a firewall-proof reverse push with `busybox tcpsvd` on the router (`busybox tcpsvd 0.0.0.0 9001 sh -c 'cat > /tmp/mig'` -> `nc -N 192.168.1.1 9001 < bcm685xx-migration-tools`).
   - Run `chmod +x /tmp/mig && /tmp/mig --listen 0.0.0.0:3333`.
3. **Full Backup & Stage-1 U-Boot Migration (`http://192.168.1.1:3333`)**:
   - Download & SHA-256 verify **`mtd0` (`brcmnand.0`, full 256 MiB NAND)**, **`mtd1` (`loader`)**, and **`mtd4` (`factory`, JFFS2 BOSA cal + MAC/SN)**.
   - Build `factory.bin` on your PC:
     ```sh
     bcm685xx-factory build --board fiberhome-hg5382a3 \
       --loader mtd1-loader.bin --oem-factory mtd4-factory.bin -o factory.bin
     ```
   - Upload `fiberhome-hg5382a3/u-boot.bin`, click **Start migration**, then **Reboot router now**.
   - **Direct-bootfs1 mode (optional)**: instead of `u-boot.bin` you can select a **`bootfs1` FIT** (e.g. `bootfs1-direct.fit`, built by `scripts/mk-bcm685xx-bootfs.sh`: stock ATF + our PIE U-Boot at 0x01000000 + board fdt).  The tool then writes that FIT in place into the `bootfs1` UBI volume (readback verified), removes standby stock OS volumes, creates the `uboot_mode` / `uboot_env` / `uboot_env_r` persistence volumes, and leaves the loader uEnv, `uboot` volume and `owrt` untouched.  When a `.fit` is selected the wizard reveals a **`factory.bin` (64 KiB)** upload field - select the `factory.bin` from the previous step too (required in direct mode).  TPL/ATF then start the custom U-Boot straight from `bootfs1`.
4. **U-Boot 2026.07 Web Recovery (`http://192.168.1.1/`)**:
   - Custom U-Boot automatically boots in stock-safe **164 MiB mode** (preserving stock `ipg` & `factory` MTDs until `factory.bin` is imported).
   - **Factory 板级数据**: Upload `factory.bin` (64 KiB). *(If `image` has 0 free PEBs due to factory bad blocks, run **UBI 管理 → 安全重建 UBI** once first — it safely frees ~135 MiB inside 164 MiB without touching raw `factory` MTD — then upload `factory.bin`.)*
   - **UBI 管理**: Click **安全重建 UBI 并扩容至 253 MiB** — once `factory` is valid, U-Boot cleans stock volumes, erases `ipg` + raw `factory`, atomically updates `loader` PEB 5 -> PEB 2 to the 3-partition 253 MiB `mtdparts`, and re-attaches full **253 MiB (~235 MiB free)** `ubi0`.
   - **固件升级**: Upload `immortalwrt-bcmbca-generic-fiberhome_hg5382a3-squashfs-sysupgrade.itb` (auto-creates `rootfs_data` overlay).
   - **启动管理**: Set default boot to **OpenWrt**, click **立即启动 OpenWrt**!

   **Direct-bootfs1 mode notes for step 4**:
   - **No `uboot` UBI volume is normal**: the FIT lives in `bootfs1`, so vol 20 does not exist; `安全重建 UBI` does not require it.
   - **Factory is already imported**: the direct-bootfs1 stage-1 wrote the `factory` volume, so you can skip the **Factory 板级数据** upload and go straight to **UBI 管理 → 安全重建 UBI 并扩容至 253 MiB** (one click: cleans stock volumes, erases `ipg`/`factory`, atomically writes the 3-partition 253 MiB `loader` uEnv and re-attaches the 253 MiB `ubi0`).
   - **"更新定制 U-Boot"**: in direct mode the upload must be a **`bootfs1` FIT** (the page only accepts `.fit`); it is written in place into the existing `bootfs1` static volume (reserved PEBs unchanged) with readback verification, `bootfs2` / `metadata1/2` untouched.  A plain `u-boot.bin` is rejected.
   - **`STOK` / return-to-stock and the OEM UDP 13456 rescue are unavailable** (no stock OEM U-Boot left to run `sdk boot_img`).  To go back to stock, restore your full `mtd0` backup, or write the stock `bootfs1` FIT back (`ubiupdatevol /dev/ubi0_3 mtd7_bootfs1.bin`) together with the stock rootfs volumes.
   - A plain reboot lands in the U-Boot Web UI by default (`boot_default=recovery`); set **启动管理 → default boot = OpenWrt** if you want it to boot OpenWrt automatically.

## Build & Test

```sh
# Host unit & synthetic layout tests
cargo test --offline

# Static ARMv8.0-A (cortex-a53, no LSE) router binary
cargo build --release --offline --target aarch64-unknown-linux-musl
```

The resulting static binary is at:
`target/aarch64-unknown-linux-musl/release/bcm685xx-migration-tools`

## License

Licensed under the **GNU General Public License v2.0 or later** (`GPL-2.0-or-later`). See [LICENSE](LICENSE).
