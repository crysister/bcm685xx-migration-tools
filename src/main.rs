// SPDX-License-Identifier: GPL-2.0-or-later

#[cfg(target_os = "linux")]
mod linux_app {
    use std::io;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use axum::body::Body;
    use axum::extract::{DefaultBodyLimit, Multipart, Path};
    use axum::http::{HeaderValue, StatusCode, header};
    use axum::response::{Html, IntoResponse, Response};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde::Serialize;
    use tokio::io::AsyncReadExt;
    use tokio_util::io::ReaderStream;

    use bcm685xx_migration_tools::{display, hash, image, install, mtd, ubi, uenv};

    const INDEX_HTML: &str = include_str!("index.html");
    const MAX_UPLOAD_SIZE: usize = image::MAX_UBOOT_SIZE + 512 * 1024;
    static BUSY: AtomicBool = AtomicBool::new(false);

    #[derive(Serialize)]
    struct ApiMessage {
        ok: bool,
        message: String,
    }

    #[derive(Serialize)]
    struct ShaResponse {
        name: String,
        size: u64,
        sha256: String,
    }

    #[derive(Serialize)]
    struct StatusResponse {
        version: String,
        build: String,
        kernel: String,
        backup_exists: bool,
        physical_mtd_count: usize,
        ubi_volume_count: usize,
        ubi_avail_pebs: Option<u64>,
    }

    enum Command {
        Serve(String),
        Check,
        DryRun(Option<PathBuf>),
        Install { path: PathBuf, no_reboot: bool },
        Uninstall,
        InstallHg {
            uboot: PathBuf,
            openwrt: PathBuf,
            factory: PathBuf,
            remove_b: bool,
        },
        ActivateHg,
        BootOnceHg { reboot: bool },
        MigrateHgNames,
        InstallHgStage1 {
            uboot: PathBuf,
            openwrt: PathBuf,
            factory: PathBuf,
        },
        GenFinalLoader { input: PathBuf, output: PathBuf },
    }

    fn build_identity() -> String {
        format!(
            "bcm685xx-migration-tools {} (built {})",
            env!("CARGO_PKG_VERSION"),
            env!("BUILD_STAMP")
        )
    }

    fn html_escape(text: &str) -> String {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    }

    fn download_name(name: &str, prefix: &str) -> String {
        format!("{prefix}-{name}.bin")
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }

    fn mtd_table_html(partitions: &[mtd::Partition]) -> String {
        let physical = mtd::physical_partitions(partitions);
        if physical.is_empty() {
            return "<p class=\"hint\" data-t=\"noPartitions\">No physical MTD partitions found.</p>"
                .to_string();
        }
        let mut html = String::from(
            "<table><thead><tr>\
             <th data-t=\"device\">Device</th>\
             <th data-t=\"name\">Name</th>\
             <th data-t=\"size\">Size</th>\
             <th class=\"hide-sm\" data-t=\"eraseBlock\">Erase block</th>\
             <th class=\"hide-sm\" data-t=\"physicalOffset\">Physical offset</th>\
             <th data-t=\"writable\">Writable</th>\
             <th data-t=\"sha256\">SHA-256</th>\
             <th></th></tr></thead><tbody>",
        );
        for p in &physical {
            let offset = p
                .offset
                .map(|v| format!("0x{v:08x}"))
                .unwrap_or_else(|| "—".to_string());
            let writable = if p.writeable() {
                "<span class=\"yes\" data-t=\"yes\">yes</span>"
            } else {
                "<span class=\"no\" data-t=\"no\">no</span>"
            };
            let sha_id = format!("sha-mtd-{}", p.index);
            html.push_str(&format!(
                "<tr><td>mtd{}</td><td>{}</td><td>{}</td>\
                 <td class=\"hide-sm\">{}</td><td class=\"hide-sm\">{}</td>\
                 <td>{}</td>\
                 <td class=\"sha-cell\"><button type=\"button\" class=\"btn-link sha-btn\" data-url=\"/api/sha256/mtd/{}\" data-target=\"{sha_id}\" data-t=\"computeSha\">Compute</button> <span id=\"{sha_id}\" class=\"mono\"></span></td>\
                 <td><a data-t=\"download\" href=\"/backup/mtd/{}\">Download</a></td></tr>",
                p.index,
                html_escape(&p.name),
                display::format_size(p.size),
                display::format_size(p.erase_size),
                offset,
                writable,
                p.index,
                p.index,
            ));
        }
        html.push_str("</tbody></table>");
        html
    }

    fn ubi_table_html(volumes: &[ubi::UbiVolume]) -> String {
        if volumes.is_empty() {
            return "<p class=\"hint\" data-t=\"noUbi\">No UBI volumes found on ubi0.</p>"
                .to_string();
        }
        let mut html = String::from(
            "<table><thead><tr>\
             <th data-t=\"device\">Device</th>\
             <th data-t=\"name\">Name</th>\
             <th data-t=\"volType\">Type</th>\
             <th data-t=\"size\">Size</th>\
             <th data-t=\"sha256\">SHA-256</th>\
             <th></th></tr></thead><tbody>",
        );
        for v in volumes {
            let badge = if v.is_recommended_backup() {
                " <span class=\"badge\" data-t=\"recommended\">Recommended</span>"
            } else {
                ""
            };
            let sha_id = format!("sha-ubi-{}", v.vol_id);
            html.push_str(&format!(
                "<tr><td>ubi0_{}</td><td>{}{}</td><td>{}</td><td>{}</td>\
                 <td class=\"sha-cell\"><button type=\"button\" class=\"btn-link sha-btn\" data-url=\"/api/sha256/ubi/{}\" data-target=\"{sha_id}\" data-t=\"computeSha\">Compute</button> <span id=\"{sha_id}\" class=\"mono\"></span></td>\
                 <td><a data-t=\"download\" href=\"/backup/ubi/{}\">Download</a></td></tr>",
                v.vol_id,
                html_escape(&v.name),
                badge,
                html_escape(&v.vol_type),
                display::format_size(v.data_bytes),
                v.vol_id,
                v.vol_id,
            ));
        }
        html.push_str("</tbody></table>");
        html
    }

    fn no_store(response: &mut Response) {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }

    fn text_response(status: StatusCode, message: impl Into<String>) -> Response {
        let mut response = (status, message.into()).into_response();
        no_store(&mut response);
        response
    }

    fn json_message(status: StatusCode, ok: bool, message: impl Into<String>) -> Response {
        let mut response = Json(ApiMessage {
            ok,
            message: message.into(),
        })
        .into_response();
        *response.status_mut() = status;
        no_store(&mut response);
        response
    }

    fn file_response(file: tokio::fs::File, length: u64, disposition: String) -> Response {
        let stream = ReaderStream::with_capacity(file.take(length), 64 * 1024);
        let mut response = Response::new(Body::from_stream(stream));
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        response.headers_mut().insert(
            header::CONTENT_LENGTH,
            HeaderValue::from_str(&length.to_string()).expect("content-length"),
        );
        response.headers_mut().insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_str(&disposition).expect("content-disposition"),
        );
        no_store(&mut response);
        response
    }

    async fn index() -> Response {
        let partitions = mtd::discover_partitions().unwrap_or_default();
        let volumes = ubi::discover_ubi0().map(|(_, v)| v).unwrap_or_default();
        let kernel = install::kernel_release().unwrap_or_else(|| "unknown".to_string());
        let preflash_hidden = if install::backup_exists() {
            ""
        } else {
            "hidden"
        };
        let page = INDEX_HTML
            .replace("{{VERSION}}", env!("CARGO_PKG_VERSION"))
            .replace("{{BUILD}}", env!("BUILD_STAMP"))
            .replace("{{KERNEL}}", &html_escape(&kernel))
            .replace("{{MTD_TABLE}}", &mtd_table_html(&partitions))
            .replace("{{UBI_TABLE}}", &ubi_table_html(&volumes))
            .replace("{{PREFLASH_HIDDEN}}", preflash_hidden);
        let mut response = Html(page).into_response();
        no_store(&mut response);
        response
    }

    async fn api_status() -> Response {
        let partitions = mtd::discover_partitions().unwrap_or_default();
        let physical_mtd_count = mtd::physical_partitions(&partitions).len();
        let (ubi_avail_pebs, ubi_volume_count) = match ubi::discover_ubi0() {
            Ok((info, vols)) => (Some(info.avail_eraseblocks), vols.len()),
            Err(_) => (None, 0),
        };
        let mut response = Json(StatusResponse {
            version: env!("CARGO_PKG_VERSION").to_string(),
            build: env!("BUILD_STAMP").to_string(),
            kernel: install::kernel_release().unwrap_or_else(|| "unknown".to_string()),
            backup_exists: install::backup_exists(),
            physical_mtd_count,
            ubi_volume_count,
            ubi_avail_pebs,
        })
        .into_response();
        no_store(&mut response);
        response
    }

    async fn download_mtd(Path(index): Path<u32>) -> Response {
        let partitions = match mtd::discover_partitions() {
            Ok(p) => p,
            Err(e) => {
                return text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Reading /proc/mtd failed: {e}"),
                );
            }
        };
        let Some(p) = partitions.into_iter().find(|p| p.index == index) else {
            return text_response(StatusCode::NOT_FOUND, "MTD partition not found");
        };
        if p.is_gluebi() {
            return text_response(
                StatusCode::CONFLICT,
                format!(
                    "{} is a gluebi UBI mirror; download it via /backup/ubi/{{vol_id}} instead",
                    p.name
                ),
            );
        }
        let file = match tokio::fs::File::open(&p.path).await {
            Ok(f) => f,
            Err(e) => {
                return text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Opening {} failed: {e}", p.path.display()),
                );
            }
        };
        let disposition = format!(
            "attachment; filename=\"{}\"",
            download_name(&p.name, &format!("mtd{}", p.index))
        );
        file_response(file, p.size, disposition)
    }

    async fn download_ubi(Path(vol_id): Path<i32>) -> Response {
        let (_, volumes) = match ubi::discover_ubi0() {
            Ok(v) => v,
            Err(e) => return text_response(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
        let Some(vol) = volumes.into_iter().find(|v| v.vol_id == vol_id) else {
            return text_response(StatusCode::NOT_FOUND, "UBI volume not found");
        };
        let file = match tokio::fs::File::open(&vol.path).await {
            Ok(f) => f,
            Err(e) => {
                return text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Opening {} failed: {e}", vol.path.display()),
                );
            }
        };
        let disposition = format!(
            "attachment; filename=\"{}\"",
            download_name(&vol.name, &format!("ubi0_{}", vol.vol_id))
        );
        file_response(file, vol.data_bytes, disposition)
    }

    async fn download_pre_flash() -> Response {
        let Ok(meta) = tokio::fs::metadata(install::BACKUP_PATH).await else {
            return text_response(
                StatusCode::NOT_FOUND,
                "No pre-flash loader backup yet; it is created when migration starts",
            );
        };
        let file = match tokio::fs::File::open(install::BACKUP_PATH).await {
            Ok(f) => f,
            Err(e) => {
                return text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Opening {} failed: {e}", install::BACKUP_PATH),
                );
            }
        };
        let disposition = format!("attachment; filename=\"{}\"", install::backup_filename());
        file_response(file, meta.len(), disposition)
    }

    async fn sha256_mtd(Path(index): Path<u32>) -> Response {
        let partitions = match mtd::discover_partitions() {
            Ok(p) => p,
            Err(e) => {
                return json_message(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    false,
                    format!("Reading /proc/mtd failed: {e}"),
                );
            }
        };
        let Some(p) = partitions.into_iter().find(|p| p.index == index) else {
            return json_message(StatusCode::NOT_FOUND, false, "MTD partition not found");
        };
        if p.is_gluebi() {
            return json_message(
                StatusCode::CONFLICT,
                false,
                "Gluebi MTD mirrors are skipped; use /api/sha256/ubi/{vol_id}",
            );
        }
        let path = p.path.clone();
        let size = p.size;
        let name = p.name.clone();
        match tokio::task::spawn_blocking(move || mtd::sha256_file(&path, size)).await {
            Ok(Ok(sha256)) => {
                let mut r = Json(ShaResponse { name, size, sha256 }).into_response();
                no_store(&mut r);
                r
            }
            Ok(Err(e)) => json_message(
                StatusCode::INTERNAL_SERVER_ERROR,
                false,
                format!("Hashing failed: {e}"),
            ),
            Err(e) => json_message(
                StatusCode::INTERNAL_SERVER_ERROR,
                false,
                format!("Task error: {e}"),
            ),
        }
    }

    async fn sha256_ubi(Path(vol_id): Path<i32>) -> Response {
        let (_, volumes) = match ubi::discover_ubi0() {
            Ok(v) => v,
            Err(e) => return json_message(StatusCode::INTERNAL_SERVER_ERROR, false, e),
        };
        let Some(vol) = volumes.into_iter().find(|v| v.vol_id == vol_id) else {
            return json_message(StatusCode::NOT_FOUND, false, "UBI volume not found");
        };
        let path = vol.path.clone();
        let size = vol.data_bytes;
        let name = vol.name.clone();
        match tokio::task::spawn_blocking(move || ubi::sha256_volume(&path, size)).await {
            Ok(Ok(sha256)) => {
                let mut r = Json(ShaResponse { name, size, sha256 }).into_response();
                no_store(&mut r);
                r
            }
            Ok(Err(e)) => json_message(
                StatusCode::INTERNAL_SERVER_ERROR,
                false,
                format!("Hashing failed: {e}"),
            ),
            Err(e) => json_message(
                StatusCode::INTERNAL_SERVER_ERROR,
                false,
                format!("Task error: {e}"),
            ),
        }
    }

    async fn api_flash(mut multipart: Multipart) -> Response {
        let mut upload = None;
        loop {
            let field = match multipart.next_field().await {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(e) => {
                    return json_message(
                        StatusCode::BAD_REQUEST,
                        false,
                        format!("Parsing upload failed: {e}"),
                    );
                }
            };
            if field.name() != Some("image") {
                continue;
            }
            match field.bytes().await {
                Ok(data) => upload = Some(data.to_vec()),
                Err(e) => {
                    return json_message(
                        StatusCode::BAD_REQUEST,
                        false,
                        format!("Reading uploaded file failed: {e}"),
                    );
                }
            }
        }
        let Some(upload) = upload.filter(|d| !d.is_empty()) else {
            return json_message(
                StatusCode::BAD_REQUEST,
                false,
                "Select u-boot.bin first",
            );
        };
        if BUSY
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return json_message(
                StatusCode::CONFLICT,
                false,
                "Another flash, rollback, or reboot operation is already running",
            );
        }

        let res = tokio::task::spawn_blocking(move || install::install(&upload)).await;
        BUSY.store(false, Ordering::Release);
        match res {
            Ok(Ok(report)) => {
                let mut r = Json(report).into_response();
                no_store(&mut r);
                r
            }
            Ok(Err(err)) => json_message(StatusCode::BAD_REQUEST, false, err),
            Err(err) => json_message(
                StatusCode::INTERNAL_SERVER_ERROR,
                false,
                format!("Migration task exited unexpectedly: {err}"),
            ),
        }
    }

    async fn api_rollback() -> Response {
        if BUSY
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return json_message(
                StatusCode::CONFLICT,
                false,
                "Another operation is already running",
            );
        }
        let res = tokio::task::spawn_blocking(install::rollback).await;
        BUSY.store(false, Ordering::Release);
        match res {
            Ok(Ok(report)) => {
                let mut r = Json(report).into_response();
                no_store(&mut r);
                r
            }
            Ok(Err(err)) => json_message(StatusCode::BAD_REQUEST, false, err),
            Err(err) => json_message(
                StatusCode::INTERNAL_SERVER_ERROR,
                false,
                format!("Rollback task exited unexpectedly: {err}"),
            ),
        }
    }

    fn do_reboot_now() -> io::Result<()> {
        unsafe {
            libc::sync();
            if libc::reboot(libc::RB_AUTOBOOT) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    async fn api_reboot() -> Response {
        if unsafe { libc::geteuid() } != 0 {
            return json_message(
                StatusCode::FORBIDDEN,
                false,
                "Reboot requires root privileges",
            );
        }
        if BUSY
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return json_message(
                StatusCode::CONFLICT,
                false,
                "Cannot reboot while an operation is in progress",
            );
        }
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(800)).await;
            if let Err(err) = do_reboot_now() {
                eprintln!("Reboot failed: {err}");
                BUSY.store(false, Ordering::Release);
            }
        });
        json_message(StatusCode::OK, true, "Reboot scheduled")
    }

    fn parse_args() -> Result<Command, String> {
        let mut listen = "0.0.0.0:3333".to_string();
        let mut check = false;
        let mut dry_run = false;
        let mut uninstall = false;
        let mut install_path: Option<PathBuf> = None;
        let mut no_reboot = false;
        let mut install_hg_uboot: Option<PathBuf> = None;
        let mut openwrt_path: Option<PathBuf> = None;
        let mut factory_path: Option<PathBuf> = None;
        let mut remove_b = false;
        let mut activate_hg = false;
        let mut boot_once_hg = false;
        let mut migrate_hg_names = false;
        let mut install_hg_stage1 = false;
        let mut gen_final_loader = false;
        let mut loader_out: Option<PathBuf> = None;

        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--listen" => {
                    listen = args
                        .next()
                        .ok_or_else(|| "--listen requires <addr:port>".to_string())?;
                }
                "--check" => check = true,
                "--dry-run" => dry_run = true,
                "--install" => {
                    let p = args
                        .next()
                        .ok_or_else(|| "--install requires <u-boot.bin>".to_string())?;
                    install_path = Some(PathBuf::from(p));
                }
                "--uninstall" => uninstall = true,
                "--no-reboot" => no_reboot = true,
                "--install-hg" => {
                    let p = args.next().ok_or("--install-hg requires <u-boot.bin>")?;
                    install_hg_uboot = Some(PathBuf::from(p));
                }
                "--openwrt" => {
                    let p = args.next().ok_or("--openwrt requires <sysupgrade.itb>")?;
                    openwrt_path = Some(PathBuf::from(p));
                }
                "--factory" => {
                    let p = args.next().ok_or("--factory requires <factory.bin>")?;
                    factory_path = Some(PathBuf::from(p));
                }
                "--remove-redundant-b" => remove_b = true,
                "--activate-hg" => activate_hg = true,
                "--boot-once-hg" => boot_once_hg = true,
                "--migrate-hg-names" => migrate_hg_names = true,
                "--install-hg-stage1" => {
                    let p = args.next().ok_or("--install-hg-stage1 requires <u-boot.bin>")?;
                    install_hg_stage1 = true;
                    install_hg_uboot = Some(PathBuf::from(p));
                }
                "--gen-final-loader" => {
                    let p = args.next().ok_or("--gen-final-loader requires <loader.bin>")?;
                    gen_final_loader = true;
                    install_path = Some(PathBuf::from(p));
                }
                "--loader-out" => {
                    let p = args.next().ok_or("--loader-out requires <path>")?;
                    loader_out = Some(PathBuf::from(p));
                }
                "--version" | "-V" => {
                    println!("{}", build_identity());
                    std::process::exit(0);
                }
                "--help" | "-h" => {
                    println!(
                        "usage: bcm685xx-migration-tools [options]\n\n  \
                         --listen <addr:port>   start Web wizard (default 0.0.0.0:3333)\n  \
                         --check                inspect MTD/loader/UBI state (read-only)\n  \
                         --dry-run              validate image & plan without writing\n  \
                         --install <u-boot.bin> perform Phase A (UBI) + Phase B (PEB 5 -> PEB 2)\n  \
                         --uninstall            restore stock bootcmd in PEB 5 -> PEB 2\n  \
                         --no-reboot            do not reboot after --install\n  \
                         --install-hg <u-boot.bin> --openwrt <itb> --factory <bin> [--remove-redundant-b]\n  \
                         --activate-hg          allow HG5382A3 U-Boot chain (mode=0)\n  \
                         --boot-once-hg         one-shot trial boot into OpenWrt\n  \
                         --migrate-hg-names     rename legacy tewa_* names to hg5382a3_*\n  \
                         --install-hg-stage1 <u-boot.bin> --openwrt <itb> --factory <bin>\n  \
                                                stage 1 under OEM Linux (keep stock mtdparts)\n  \
                         --gen-final-loader <loader.bin> --loader-out <out>\n  \
                                                produce 2 MiB loader with 253 MiB mtdparts\n  \
                         --version              print version and build stamp"
                    );
                    std::process::exit(0);
                }
                other if dry_run && install_path.is_none() && !other.starts_with('-') => {
                    install_path = Some(PathBuf::from(other));
                }
                _ => return Err(format!("Unknown argument: {arg}")),
            }
        }

        if check {
            return Ok(Command::Check);
        }
        if dry_run {
            return Ok(Command::DryRun(install_path));
        }
        if uninstall {
            if install_path.is_some() {
                return Err("--uninstall cannot be combined with --install".to_string());
            }
            return Ok(Command::Uninstall);
        }
        if install_hg_stage1 {
            let uboot = install_hg_uboot.ok_or("--install-hg-stage1 requires <u-boot.bin>")?;
            let openwrt = openwrt_path.ok_or("--install-hg-stage1 requires --openwrt <sysupgrade.itb>")?;
            let factory = factory_path.ok_or("--install-hg-stage1 requires --factory <factory.bin>")?;
            return Ok(Command::InstallHgStage1 { uboot, openwrt, factory });
        }
        if gen_final_loader {
            let input = install_path.ok_or("--gen-final-loader requires <loader.bin>")?;
            let output = loader_out.ok_or("--gen-final-loader requires --loader-out <path>")?;
            return Ok(Command::GenFinalLoader { input, output });
        }
        if let Some(uboot) = install_hg_uboot {
            let openwrt = openwrt_path.ok_or("--install-hg requires --openwrt <sysupgrade.itb>")?;
            let factory = factory_path.ok_or("--install-hg requires --factory <factory.bin>")?;
            return Ok(Command::InstallHg { uboot, openwrt, factory, remove_b });
        }
        if activate_hg {
            return Ok(Command::ActivateHg);
        }
        if boot_once_hg {
            return Ok(Command::BootOnceHg { reboot: !no_reboot });
        }
        if migrate_hg_names {
            return Ok(Command::MigrateHgNames);
        }
        if let Some(path) = install_path {
            return Ok(Command::Install { path, no_reboot });
        }
        Ok(Command::Serve(listen))
    }

    pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
        let cmd = parse_args()?;
        println!("{}", build_identity());
        match cmd {
            Command::Check => {
                print!("{}", install::check_system()?);
                Ok(())
            }
            Command::DryRun(path) => {
                let data = match path {
                    Some(p) => Some(std::fs::read(&p).map_err(|e| {
                        format!("Reading {} failed: {e}", p.display())
                    })?),
                    None => None,
                };
                print!("{}", install::dry_run(data.as_deref())?);
                Ok(())
            }
            Command::Install { path, no_reboot } => {
                let data = std::fs::read(&path)
                    .map_err(|e| format!("Reading {} failed: {e}", path.display()))?;
                let report = install::install(&data)?;
                println!("{}", report.message);
                println!("U-Boot SHA-256: {}", report.uboot_sha256);
                println!("Backup SHA-256: {}", report.backup_sha256);
                if no_reboot {
                    println!("--no-reboot specified; reboot manually when ready.");
                } else {
                    println!("Rebooting in 2 seconds...");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    do_reboot_now()?;
                }
                Ok(())
            }
            Command::InstallHg { uboot, openwrt, factory, remove_b } => {
                let u_data = std::fs::read(&uboot).map_err(|e| format!("Reading {} failed: {e}", uboot.display()))?;
                let o_data = std::fs::read(&openwrt).map_err(|e| format!("Reading {} failed: {e}", openwrt.display()))?;
                let f_data = std::fs::read(&factory).map_err(|e| format!("Reading {} failed: {e}", factory.display()))?;
                println!("{}", install::install_hg(&u_data, &o_data, &f_data, remove_b)?);
                Ok(())
            }
            Command::BootOnceHg { reboot } => {
                println!("{}", install::boot_once_hg(reboot)?);
                Ok(())
            }
            Command::ActivateHg => {
                println!("{}", install::activate_hg()?);
                Ok(())
            }
            Command::MigrateHgNames => {
                println!("{}", install::migrate_hg_names()?);
                Ok(())
            }
            Command::InstallHgStage1 { uboot, openwrt, factory } => {
                let u_data = std::fs::read(&uboot).map_err(|e| format!("Reading {} failed: {e}", uboot.display()))?;
                let o_data = std::fs::read(&openwrt).map_err(|e| format!("Reading {} failed: {e}", openwrt.display()))?;
                let f_data = std::fs::read(&factory).map_err(|e| format!("Reading {} failed: {e}", factory.display()))?;
                println!("{}", install::install_hg_stage1(&u_data, &o_data, &f_data)?);
                Ok(())
            }
            Command::GenFinalLoader { input, output } => {
                let loader = std::fs::read(&input).map_err(|e| format!("Reading {} failed: {e}", input.display()))?;
                let (out, plan) = uenv::plan_final_loader(&loader)?;
                std::fs::write(&output, &out).map_err(|e| format!("Writing {} failed: {e}", output.display()))?;
                println!("final loader written to {} ({} bytes, active {} B)", output.display(), out.len(), plan.new_active_bytes);
                println!("  bootcmd: \"{}\" -> \"{}\"", plan.old_bootcmd, plan.new_bootcmd);
                println!("  mtdparts: {}", uenv::HG_MTDPARTS);
                println!("  sha256: {}", hash::sha256_hex(&out));
                Ok(())
            }
            Command::Uninstall => {
                let report = install::uninstall()?;
                println!("{}", report.message);
                Ok(())
            }
            Command::Serve(listen) => {
                if unsafe { libc::geteuid() } != 0 {
                    eprintln!("warning: not running as root; flashing and rollback will be refused");
                }
                let app = Router::new()
                    .route("/", get(index))
                    .route("/api/status", get(api_status))
                    .route("/backup/pre-flash", get(download_pre_flash))
                    .route("/backup/mtd/{index}", get(download_mtd))
                    .route("/backup/ubi/{vol_id}", get(download_ubi))
                    .route("/api/sha256/mtd/{index}", get(sha256_mtd))
                    .route("/api/sha256/ubi/{vol_id}", get(sha256_ubi))
                    .route("/api/flash", post(api_flash))
                    .route("/api/rollback", post(api_rollback))
                    .route("/api/reboot", post(api_reboot))
                    .layer(DefaultBodyLimit::max(MAX_UPLOAD_SIZE));
                let listener = tokio::net::TcpListener::bind(&listen).await?;
                println!("BCM685xx migration tools listening on http://{listen}");
                axum::serve(listener, app).await?;
                Ok(())
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn part(index: u32, name: &str, mtd_type: &str) -> mtd::Partition {
            mtd::Partition {
                index,
                name: name.to_string(),
                size: 0x20_0000,
                erase_size: 0x2_0000,
                offset: Some(0),
                flags: Some(mtd::MTD_WRITEABLE),
                mtd_type: Some(mtd_type.to_string()),
                path: PathBuf::from(format!("/dev/mtd{index}")),
            }
        }

        #[test]
        fn mtd_table_skips_gluebi_mirrors() {
            let html = mtd_table_html(&[
                part(1, "loader", "nand"),
                part(2, "image", "nand"),
                part(3, "rootfs2", "ubi"),
            ]);
            assert!(html.contains("/backup/mtd/1"));
            assert!(html.contains("/backup/mtd/2"));
            assert!(!html.contains("/backup/mtd/3"));
            assert!(!html.contains("rootfs2"));
        }

        #[test]
        fn ubi_table_highlights_factory_volumes() {
            let vol = |vol_id: i32, name: &str| ubi::UbiVolume {
                vol_id,
                name: name.to_string(),
                vol_type: "dynamic".to_string(),
                data_bytes: 1024,
                reserved_ebs: 1,
                path: PathBuf::from(format!("/dev/ubi0_{vol_id}")),
            };
            let html = ubi_table_html(&[vol(6, "rootfs2"), vol(13, "bob"), vol(5, "bootfs2")]);
            assert!(html.contains("/backup/ubi/6"));
            assert!(html.contains("/backup/ubi/13"));
            assert!(html.contains("Recommended"));
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    linux_app::run().await
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("bcm685xx-migration-tools requires Linux MTD/UBI character devices");
}
