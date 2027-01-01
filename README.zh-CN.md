<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
> 🌐 语言切换：**简体中文** | [English](README.md)

# bcm685xx-migration-tools — Broadcom BCM685xx 免拆机刷机与救砖工具

100% 纯 Rust 源码实现的**免拆机（无需 TTL 焊线/拆外壳）**特权级刷机迁移与救砖工具，专为运行原厂系统的 **Broadcom BCM685xx** 光网关打造：

- **天翼 TEWA-1108V（`BCM68560_B1`）** — Broadcom U-Boot 2019.07 `loader`（`uEnv1@0xaf000`）+ `image` UBI（原厂 Linux 4.19）
- **烽火 HG5382A3（`BCM68560_B1`, `968560REF`）** — Broadcom U-Boot 2019.07 `loader`（`uEnv1@0xb5000`）+ `image`/`ipg`/`factory` MTD（原厂 Linux 4.19，自动解锁 `/dev/fhdrv_kdrv_board` 内核写保护），并内置纯 Rust 烽火原厂 UDP 13456（`FHBD`）离线救砖客户端
- **索尼 NSD-G3000T / MARINER（`BCM68580_B0`, `968580XREF`）** — Broadcom CFE + 19-MTD `SCFLMAPOK` 布局（原厂 Linux 4.1.52）

单文件静态编译为 `aarch64-unknown-linux-musl` 可执行文件，严格面向 **ARMv8.0-A（`cortex-a53`，零 LSE 指令）**，可在古老的原厂 Linux 4.1 / 4.19 及 OpenWrt / ImmortalWrt 中直接运行。**零闭源二进制、零 `.ko` 模块、零内置预编译镜像**。

---

## 一、统一分区与 UBI 卷规范

三款机型迁移完成后统一采用同一套清晰、可回滚的 UBI 卷布局：

| UBI 卷名 | 卷类型 | 用途说明 |
|---|---|---|
| `uboot`（BCM68560 为 vol 20） | 静态卷 | 定制 PIE U-Boot 2026.07（BCM68560 链接于 `0x06000000`） |
| `uboot_mode`（vol 21 / `kfs_1`） | 动态卷（4 字节） | `0` = 定制 U-Boot，`STOK`（`0x53544f4b`）= 移交原厂启动，`TRY1`（`0x54525931`）= 单次试启动 |
| `uboot_env` / `uboot_env_r` | 动态卷（16 KiB × 2） | 双备份冗余 U-Boot 环境变量（`boot_default`、`boot_once`、`bcm_debug`、`bcm_egress_port`） |
| `owrt`（vol 24） | 动态卷 | OpenWrt / ImmortalWrt `sysupgrade.itb` FIT 系统镜像 |
| `rootfs_data`（vol 25） | 动态卷（初始空卷） | 首次启动自动格式化为 UBIFS 持久化覆盖层（保留 2 PEB 给 Fastmap） |
| `factory`（vol 26） | 静态卷（64 KiB） | 统一格式的板级硬件身份与光校准数据（由 `bcm685xx-factory` 生成） |

> 旧版卷名（`tewa_*`、`hg5382a3_*`、`g3000t_*`）在 U-Boot 与 `fw_env` 中均保持运行时兼容。

---

## 二、核心安全特性

- **自动机型识别与防误刷互锁（`--board tewa-1108v | fiberhome-hg5382a3 | sony-g3000t`）**：
  - 自动根据 `/proc/mtd` 与设备树识别具体机型；
  - 写入前强制校验目标 `u-boot.bin` 内嵌设备树（FDT）与 `_TEXT_BASE`，**跨机型错误镜像 100% 拦截拒绝**。
- **双保险写入顺序（PEB 5 → 回读校验 → PEB 2）**：写入 `loader` 环境变量前先将完整 2 MiB 原厂 `loader` 备份到 `/tmp`，仅在备份区 PEB 5 写入并完成 128 KiB 逐字节回读校验后，才原子更新主区 PEB 2，最大程度杜绝断电/异常变砖。
- **中英双语 Web 图形向导（`--listen 0.0.0.0:3333`）**：浏览器三步可视化完成「备份原厂分区 → 上传并校验 U-Boot 迁移 → 重启或一键回滚」。

---

## 三、实战刷机教程（零基础分步指南）

> **准备文件**（请提前准备好对应机型的以下 4 个文件）：
> 1. 路由器端静态二进制：`bcm685xx-migration-tools`（`aarch64-unknown-linux-musl`）
> 2. 电脑端板级生成工具：`bcm685xx-factory`
> 3. 对应机型的定制 U-Boot：`output/<机型>/u-boot.bin`；HG5382A3 也可用**直替 bootfs1 的 FIT 镜像**（如 `bootfs1-direct.fit`，由 U-Boot 仓库的 `scripts/mk-bcm685xx-bootfs.sh` 生成，见下文「直替 bootfs1 模式」）
> 4. 对应机型的 ImmortalWrt 固件：`immortalwrt-bcmbca-generic-<机型>-squashfs-sysupgrade.itb`

### 方案 A：烽火 HG5382A3（从原厂 164 MiB 到完整 253 MiB ImmortalWrt）

#### 第 1 步：连接网线并开启原厂 Telnet
1. 用网线将电脑直连光猫 **LAN2 口**（强烈推荐：LAN2 在原厂 UDP 救砖、定制 U-Boot 2026.07 与 OpenWrt 下均默认连通），电脑网卡配置静态 IP `192.168.1.2/24`（或自动获取）。
2. 开启原厂 Telnet（按出厂批次/原厂固件版本选择对应方式）：
   - **旧批次（2025 年 10 月以前出厂）**：查看光猫机身底部贴纸上的 **12 位大写 MAC 地址（去掉冒号）**，在电脑终端执行以下请求开启 Telnet：
     ```sh
     curl "http://192.168.1.1/cgi-bin/telnetenable.cgi?telnetenable=1&key=<12位大写MAC>"
     ```
   - **新批次（2025 年 10 月以后出厂）**：新版固件已封堵上述 `URL + MAC` 的方式，请通过 `/fh_tool/api` 接口使用 Python 工具开启 Telnet（以下两种方式任选其一，原理相同）：
     - **方式 1（推荐，直接通过 PyPI 安装 `fh_tool-cli`）**：需要 Python 3.8+ 环境：
       ```sh
       # 1. 安装 fh_tool-cli（或使用 uvx fh_tool-cli 直接免安装运行）
       pip install fh_tool-cli

       # 2. 配置光猫 IP 与 12 位大写 MAC（去掉冒号）
       fh-tool config set --ip 192.168.1.1 --mac <12位大写MAC>

       # 3. 探测接口端口（默认优先 8080，80 兜底）并开启 Telnet
       fh-tool probe
       fh-tool telnet enable --confirm
       ```
       > 💡 如果 `probe` 显示接口在 `80` 端口，可在命令后加上 `--fh-port 80`（例如 `fh-tool telnet enable --fh-port 80 --confirm`）。项目主页：[PyPI - fh_tool-cli](https://pypi.org/project/fh_tool-cli/)。
     - **方式 2（免装依赖单文件 Python 脚本）**：参见恩山社区帖子 [【烽火光猫】单文件管理脚本：无密码读超密、开Telnet（免装依赖）](https://www.right.com.cn/forum/thread-8491525-1-1.html)。
3. 使用 Telnet 登录 `192.168.1.1:23` 并提权至 `root`（其中 `<MAC后6位>` 为 MAC 地址最后 6 位**大写**十六进制字符）：
   - 用户名：`admin`
   - 密码：`Fh@<MAC后6位>`
   > ⚠️ **移动版（CM）固件特别提示**：用 `admin` 登录后默认是普通用户 `uid=1000`，直接执行 `chmod`/`dd` 会报 `Operation not permitted`。务必紧接着执行提权：
   - 输入 `su`，回车后输入提权密码：`hg2x0<MAC后6位>`
   - 输入 `id` 确认已显示 `uid=0(root)`。

#### 第 2 步：上传迁移工具并启动 Web 向导
> 注意：原厂固件自带的 `/bin/curl` 因缺少 `libssl.so.1.1` 会报错，请使用以下三种稳定方式之一将 `bcm685xx-migration-tools` 传至光猫 `/tmp/mig`：

- **方式 1（推荐，无惧电脑防火墙 — `busybox tcpsvd` 反向推送）**：
  - 在光猫 Telnet 终端运行监听：
    ```sh
    busybox tcpsvd 0.0.0.0 9001 sh -c 'cat > /tmp/mig'
    ```
  - 在电脑终端推送文件（推送完成后在光猫端按 `Ctrl+C` 结束监听）：
    ```sh
    nc -N 192.168.1.1 9001 < bcm685xx-migration-tools
    ```
- **方式 2（原厂内置 wget）**：在电脑开本地 HTTP 服务，光猫执行 `/fhrom/bin/wget -O /tmp/mig http://192.168.1.2:8000/bcm685xx-migration-tools`。
- **方式 3（TFTP）**：光猫执行 `tftp -g -r bcm685xx-migration-tools -l /tmp/mig 192.168.1.2`。

赋予执行权限并启动 Web 向导：
```sh
chmod +x /tmp/mig && /tmp/mig --listen 0.0.0.0:3333
```

#### 第 3 步：完整备份原厂闪存并执行 Stage-1 U-Boot 迁移
1. 电脑浏览器打开 **`http://192.168.1.1:3333`**。
2. 在 **「1. 备份原厂分区与数据」** 中，务必下载并妥善保存以下三个标有「推荐」的分区（同时核对页面显示的 SHA-256）：
   - **`mtd0`（`brcmnand.0`，完整 256 MiB NAND 整片备份）** — 未来随时一键回原厂的唯一凭证！
   - **`mtd1`（`loader`，2 MiB）**
   - **`mtd4`（`factory`，2 MiB 原厂 JFFS2 光校准与 MAC/SN）**
3. 在电脑端用 `bcm685xx-factory` 生成统一的 64 KiB `factory.bin`（严格排除个人密码等隐私）：
   ```sh
   bcm685xx-factory build --board fiberhome-hg5382a3 \
     --loader mtd1-loader.bin --oem-factory mtd4-factory.bin -o factory.bin
   ```
   *(也可直接用整片备份生成：`bcm685xx-factory build --board fiberhome-hg5382a3 --nand-dump mtd0-brcmnand-full.bin -o factory.bin`)*
4. 切换到 **「2. 上传镜像并迁移」**，选择 `fiberhome-hg5382a3/u-boot.bin`（工具会自动通过 `/dev/fhdrv_kdrv_board` 解除原厂 MTD 写保护），点击 **「开始迁移」**；等待校验成功提示后点击 **「立即重启路由器」**。
   - **直替 bootfs1 模式（可选）**：如果第 3 个文件换成 `bootfs1-direct.fit`（包含 ATF + 定制 U-Boot + 板级 fdt 的 FIT），工具会自动按直替模式安装：把该 FIT 原位写入 `bootfs1` 静态卷并回读校验，同时创建 `uboot_mode` / `uboot_env` / `uboot_env_r` 持久卷；**不写 `uboot` 卷、不改 `loader` uEnv、不写 `owrt`**。此时页面会多出一个 **`factory.bin`（64 KiB）** 上传框——把第 3 步生成的 `factory.bin` 一并选上再点「开始迁移」（直替模式必需）。之后重启由 TPL/ATF 直接加载 `bootfs1` 里的定制 U-Boot。

#### 第 4 步：U-Boot 2026.07 Web Recovery 扩容与刷入 ImmortalWrt
1. 重启后约 10 秒，电脑浏览器打开 **`http://192.168.1.1/`**（确保电脑 IP 为 `192.168.1.2/24`）。此时定制 U-Boot 自动以原厂安全的 **164 MiB 模式**运行。
2. 进入 **「Factory 板级数据」**，上传第 3 步生成的 `factory.bin`（64 KiB）。
   > 💡 *提示*：如果因原厂闪存存在少量出厂坏块导致当前 164 MiB `image` 剩余 0 个可用 PEB 而无法直接写入 `factory.bin`，请先去 **「UBI 管理」** 执行一次 **「安全重建 UBI」**（此时仅清理 164 MiB 内的原厂废弃卷，绝不会触碰原始 `factory` MTD，可立刻腾出 ~135 MiB 空间），然后再回来上传 `factory.bin`。
3. 确认 `factory.bin` 校验通过后，进入 **「UBI 管理」**，点击 **「安全重建 UBI 并扩容至 253 MiB」**：U-Boot 将自动擦除 `ipg` 与旧 `factory`、原子更新 `loader` 到 3 分区 253 MiB 布局并重新挂载完整 **253 MiB（约 235 MiB 可用）** `ubi0`。
4. 进入 **「固件升级」**，上传 `immortalwrt-bcmbca-generic-fiberhome_hg5382a3-squashfs-sysupgrade.itb`（刷写并校验完成后将自动创建占据全部剩余空间的 `rootfs_data`）。
5. 进入 **「启动管理」**，将默认启动项设为 **OpenWrt**，点击 **「立即启动 OpenWrt」**，完成刷机！

**直替 bootfs1 模式下的差异（第 4 步注意点）**：

- **没有 `uboot` 卷是正常的**：直替模式把 U-Boot 放在 `bootfs1` 的 FIT 里，UBI 中不再有 `uboot` 卷（vol 20），`安全重建 UBI` 也不会要求它。
- **Factory 已就绪**：直替模式的 Stage-1 已经把 `factory.bin` 写进 `factory` 卷，所以第 4 步第 2 小步可直接跳过，直接去 **「UBI 管理」** 点 **「安全重建 UBI 并扩容至 253 MiB」**（会一次完成：清理原厂卷 + 擦除 `ipg`/`factory` + 原子写 `loader` 3 分区 253 MiB 表 + 重新挂载 253 MiB `ubi0`）。
- **「更新定制 U-Boot」**：直替模式上传的是 **`bootfs1` FIT**（如 `bootfs1-direct.fit`），页面会只接受 `.fit`；写入时「原位」更新 `bootfs1` 静态卷（保留其预留 PEB）并回读校验，`bootfs2` / `metadata1/2` 不会被动。上传普通 `u-boot.bin` 会被拒绝。
- **`STOK` / 回原厂、原厂 UDP 13456 救砖通道不可用**：原厂 OEM U-Boot 已被替换，无法用 `sdk boot_img` 移交回原厂。要回原厂，用第 3 步备份的整片 `mtd0` 做整片恢复，或在 OpenWrt 里用 `ubiupdatevol /dev/ubi0_3 mtd7_bootfs1.bin` 把原厂 `bootfs1` FIT 写回去（同时恢复原厂 rootfs 卷）。
- 重启后默认会停在 U-Boot Web 页面（`boot_default=recovery`）；要每次自动进 OpenWrt，在 **「启动管理」** 把默认启动项设为 **OpenWrt** 即可。

---

### 方案 B：天翼 TEWA-1108V（免拆机刷机流程）

1. 通过原厂 Telnet / SSH 获取 `root` 权限，将 `bcm685xx-migration-tools` 传输到 `/tmp/mig`，执行：
   ```sh
   chmod +x /tmp/mig && /tmp/mig --listen 0.0.0.0:3333
   ```
2. 浏览器打开 `http://192.168.1.1:3333`：
   - 完整备份 **`mtd0`（整片 256 MiB NAND）**、**`loader`**，以及 UBI 中的 **`bob`**（光模块校准）与 **`data`** 卷；
   - 在电脑端生成 `factory.bin`：
     ```sh
     bcm685xx-factory build --loader loader.bin --bob bob.bin --data data.bin -o factory.bin
     ```
   - 在第 2 步上传 `tewa-1108v/u-boot.bin` 完成迁移并重启。
3. 重启后访问 U-Boot Web Recovery（`http://192.168.1.1/`）：
   - 在 **「Factory 板级数据」** 上传 `factory.bin`；
   - 在 **「UBI 管理」** 点击 **「安全重建 UBI」** 释放完整空间；
   - 在 **「固件升级」** 上传 `immortalwrt-bcmbca-generic-tianyi_tewa_1108v-squashfs-sysupgrade.itb`；
   - 在 **「启动管理」** 将默认启动设为 **OpenWrt** 并启动。

---

### 方案 C：索尼 NSD-G3000T（BCM68580 CFE 迁移要点）

1. 在原厂 Linux（4.1.52）中获取 `root` 后运行 `/tmp/mig --listen 0.0.0.0:3333`：
   - 备份推荐分区：**`mtd0`（`cferom`）**、**`mtd13`（`pcbasn`）**、**`mtd14`（`protect`）**，以及整片 NAND（或 `mtd10` `kfs_2` 用于提取可选的 10G PHY/SerDes 固件）；
   - 在电脑端用 `bcm685xx-factory` 生成 `factory.bin`（并可选提取 `bcm84891l_b0.bin` / `bcm6858_merlin.bin`，详见 `bcm685xx-factory/README.zh-CN.md`）；
   - 上传 `sony-g3000t/u-boot.bin`（工具内置强写锁保护，绝不误改受保护分区），迁移完成后重启进入 U-Boot Web Recovery 刷入 `immortalwrt-bcmbca-generic-sony_nsd_g3000t-squashfs-sysupgrade.itb`。
2. 如需切换 CFE 双槽启动标志，可使用命令行参数 `--set-bootflag <slot1|slot2|try1|try2>` 安全更新 `mtd12` 的第 `7..9` 字节。

---

## 四、命令行模式与离线救砖参考

```sh
# 只读环境巡检（检查 MTD、loader/uEnv、OTP 与现有 UBI 卷）
./bcm685xx-migration-tools --check

# 演练校验（不写入任何闪存）；也可以传 bootfs1-direct.fit（直替模式，校验 bootfs1 卷容量）
./bcm685xx-migration-tools --dry-run u-boot.bin
./bcm685xx-migration-tools --dry-run bootfs1-direct.fit

# 直替模式安装（以下两条会自动识别 bootfs1-direct.fit，不需要 --openwrt）
./bcm685xx-migration-tools --install-hg-stage1 bootfs1-direct.fit --factory factory.bin
./bcm685xx-migration-tools --install-hg-full bootfs1-direct.fit --factory factory.bin [--openwrt openwrt.itb]

# 命令行直接安装定制 U-Boot（支持 --no-reboot 跳过自动重启）
./bcm685xx-migration-tools --install u-boot.bin [--board <机型>] [--no-reboot]

# 启动标志位切换（写入 uboot_mode）
./bcm685xx-migration-tools --boot-trial-once   # 单次试启动 (TRY1)
./bcm685xx-migration-tools --activate          # 永久启用定制 U-Boot (0)
./bcm685xx-migration-tools --return-to-stock   # 移交原厂系统 (STOK)

# 卸载并恢复原厂引导路径（PEB 5 -> PEB 2 或 G3000T 回滚）
./bcm685xx-migration-tools --uninstall

# 【烽火 HG5382A3 专属】电脑端离线 UDP 13456 (FHBD) 救砖客户端
# 仅恢复 loader PEB 2 & PEB 5，绝不触碰 SPL/MCB！
# 1. 探测原厂 U-Boot UDP 救砖窗口
bcm685xx-migration-tools --rescue-hg-udp probe --target 192.168.1.1:13456
# 2. 注入原厂 loader 备份进行离线恢复
bcm685xx-migration-tools --rescue-hg-udp restore --loader mtd1-loader.bin --target 192.168.1.1:13456
# 3. 进入原厂 U-Boot 交互救砖 Shell
bcm685xx-migration-tools --rescue-hg-udp shell --target 192.168.1.1:13456
```

> **如何完整回到原厂系统？**
> 只要保留了整片 256 MiB NAND 备份（`mtd0-brcmnand-full.bin`），任何时候进入定制 U-Boot Web Recovery（`http://192.168.1.1`）→ **「备份与回原厂」** → 选择整片原厂备份，即可安全、完整恢复至出厂原厂固件（自动跳过全 `0xFF` 页防止 ECC 错误，永久保护 SPL 与坏块表）。

---

## 五、自行编译与测试

```sh
# 宿主机单元测试与合成布局测试
cargo test --offline

# 编译静态 ARMv8.0-A（cortex-a53，无 LSE）路由器可执行文件
cargo build --release --offline --target aarch64-unknown-linux-musl
```

生成的单文件静态二进制位于：
`target/aarch64-unknown-linux-musl/release/bcm685xx-migration-tools`

## 开源协议

遵循 **GNU General Public License v2.0 or later**（`GPL-2.0-or-later`）。详见 [LICENSE](LICENSE)。
