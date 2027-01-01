// SPDX-License-Identifier: GPL-2.0-or-later

#[cfg(target_os = "linux")]
mod linux_app {
    use std::io;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::Body;
    use axum::extract::{DefaultBodyLimit, Multipart, Path, State};
    use axum::http::{HeaderValue, StatusCode, header};
    use axum::response::{Html, IntoResponse, Response};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde::Serialize;
    use tokio::io::AsyncReadExt;
    use tokio_util::io::ReaderStream;

    use bcm685xx_migration_tools::board::BoardProfile;
    use bcm685xx_migration_tools::g3000t::{self, BootflagAction};
    use bcm685xx_migration_tools::{display, hg_udp_rescue, install, mtd, ubi};

    const INDEX_HTML: &str = include_str!("index.html");
    /// Large enough for G3000T Stage-1 (2 MiB) + Stage-2 U-Boot (1.2 MiB) multipart form.
    const MAX_UPLOAD_SIZE: usize = 4 * 1024 * 1024;
    static BUSY: AtomicBool = AtomicBool::new(false);

    #[derive(Clone)]
    struct AppState {
        board: BoardProfile,
    }

    #[derive(Serialize)]
    struct ApiMessage {
        ok: bool,
        message: String,
    }

    #[derive(Serialize)]
    struct DirectMessage {
        ok: bool,
        direct: bool,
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
        board: String,
        kernel: String,
        backup_exists: bool,
        physical_mtd_count: usize,
        ubi_volume_count: usize,
        ubi_avail_pebs: Option<u64>,
    }

    enum Command {
        Serve {
            listen: String,
            board: Option<BoardProfile>,
        },
        Check {
            board: Option<BoardProfile>,
        },
        DryRun {
            board: Option<BoardProfile>,
            uboot: Option<PathBuf>,
            stage1: Option<PathBuf>,
            force_otp_unverified: bool,
        },
        Install {
            board: Option<BoardProfile>,
            uboot: PathBuf,
            stage1: Option<PathBuf>,
            force_otp_unverified: bool,
            no_reboot: bool,
        },
        InstallHgStage1 {
            uboot: PathBuf,
            openwrt: Option<PathBuf>,
            factory: PathBuf,
            trial_once: bool,
            no_reboot: bool,
        },
        InstallHgFull {
            uboot: PathBuf,
            openwrt: Option<PathBuf>,
            factory: PathBuf,
            no_reboot: bool,
        },
        GenFinalLoader {
            input: PathBuf,
            output: PathBuf,
        },
        SetModeCookie {
            cookie: u32,
            label: &'static str,
        },
        RescueHgUdp {
            mode: String,
            loader: Option<PathBuf>,
            target: String,
            hwcfg: u32,
            rounds: u32,
            delay_ms: u64,
        },
        Uninstall {
            board: Option<BoardProfile>,
        },
        SetBootflag {
            action: BootflagAction,
        },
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

    fn mtd_table_html_for_board(partitions: &[mtd::Partition], board: BoardProfile) -> String {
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
            let badge = if (board == BoardProfile::SonyG3000t
                && g3000t::is_recommended_backup_mtd(&p.name))
                || (board == BoardProfile::FiberhomeHg5382a3
                    && matches!(p.name.as_str(), "brcmnand.0" | "loader" | "factory"))
                || (board == BoardProfile::Tewa1108v && p.name == "loader")
            {
                " <span class=\"badge\" data-t=\"recommended\">Recommended</span>"
            } else {
                ""
            };
            let sha_id = format!("sha-mtd-{}", p.index);
            html.push_str(&format!(
                "<tr><td>mtd{}</td><td>{}{}</td><td>{}</td>\
                 <td class=\"hide-sm\">{}</td><td class=\"hide-sm\">{}</td>\
                 <td>{}</td>\
                 <td class=\"sha-cell\"><button type=\"button\" class=\"btn-link sha-btn\" data-url=\"/api/sha256/mtd/{}\" data-target=\"{sha_id}\" data-t=\"computeSha\">Compute</button> <span id=\"{sha_id}\" class=\"mono\"></span></td>\
                 <td><a data-t=\"download\" href=\"/backup/mtd/{}\">Download</a></td></tr>",
                p.index,
                html_escape(&p.name),
                badge,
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

    #[cfg_attr(not(test), allow(dead_code))]
    fn mtd_table_html(partitions: &[mtd::Partition]) -> String {
        mtd_table_html_for_board(partitions, BoardProfile::Tewa1108v)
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

    fn multi_ubi_table_html(devices: &[ubi::UbiDeviceInfo]) -> String {
        let total_vols: usize = devices.iter().map(|d| d.volumes.len()).sum();
        if total_vols == 0 {
            return "<p class=\"hint\" data-t=\"noUbiMulti\">No attached UBI volumes found (ubi0..ubi17).</p>"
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
        for d in devices {
            let mtd_note = d
                .info
                .mtd_num
                .map(|m| format!(" (mtd{m})"))
                .unwrap_or_default();
            for v in &d.volumes {
                let badge = if v.is_recommended_g3000t_backup() {
                    " <span class=\"badge\" data-t=\"recommended\">Recommended</span>"
                } else {
                    ""
                };
                let sha_id = format!("sha-ubi-{}-{}", d.dev_index, v.vol_id);
                html.push_str(&format!(
                    "<tr><td>ubi{}_{}{}</td><td>{}{}</td><td>{}</td><td>{}</td>\
                     <td class=\"sha-cell\"><button type=\"button\" class=\"btn-link sha-btn\" data-url=\"/api/sha256/ubi/{}/{}\" data-target=\"{sha_id}\" data-t=\"computeSha\">Compute</button> <span id=\"{sha_id}\" class=\"mono\"></span></td>\
                     <td><a data-t=\"download\" href=\"/backup/ubi/{}/{}\">Download</a></td></tr>",
                    d.dev_index,
                    v.vol_id,
                    mtd_note,
                    html_escape(&v.name),
                    badge,
                    html_escape(&v.vol_type),
                    display::format_size(v.data_bytes),
                    d.dev_index,
                    v.vol_id,
                    d.dev_index,
                    v.vol_id,
                ));
            }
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

    async fn index(State(state): State<Arc<AppState>>) -> Response {
        let board = state.board;
        let partitions = mtd::discover_partitions().unwrap_or_default();
        let kernel = install::kernel_release().unwrap_or_else(|| "unknown".to_string());

        let (ubi_table, preflash_exists, g3000t_hidden, tewa_hidden) = match board {
            BoardProfile::Tewa1108v | BoardProfile::FiberhomeHg5382a3 => {
                let volumes = ubi::discover_ubi0().map(|(_, v)| v).unwrap_or_default();
                (
                    ubi_table_html(&volumes),
                    install::backup_exists(),
                    "hidden",
                    "",
                )
            }
            BoardProfile::SonyG3000t => {
                let devs = ubi::discover_all_ubi().unwrap_or_default();
                (
                    multi_ubi_table_html(&devs),
                    g3000t::live::backup_exists(),
                    "",
                    "hidden",
                )
            }
        };
        let preflash_hidden = if preflash_exists { "" } else { "hidden" };

        let page = INDEX_HTML
            .replace("{{VERSION}}", env!("CARGO_PKG_VERSION"))
            .replace("{{BUILD}}", env!("BUILD_STAMP"))
            .replace("{{BOARD_ID}}", board.cli_id())
            .replace("{{DEVICE_NAME}}", &html_escape(board.display_name()))
            .replace("{{KERNEL}}", &html_escape(&kernel))
            .replace("{{MTD_TABLE}}", &mtd_table_html_for_board(&partitions, board))
            .replace("{{UBI_TABLE}}", &ubi_table)
            .replace("{{PREFLASH_HIDDEN}}", preflash_hidden)
            .replace("{{G3000T_HIDDEN}}", g3000t_hidden)
            .replace("{{TEWA_HIDDEN}}", tewa_hidden);
        let mut response = Html(page).into_response();
        no_store(&mut response);
        response
    }

    async fn api_status(State(state): State<Arc<AppState>>) -> Response {
        let board = state.board;
        let partitions = mtd::discover_partitions().unwrap_or_default();
        let physical_mtd_count = mtd::physical_partitions(&partitions).len();
        let (ubi_avail_pebs, ubi_volume_count, backup_exists) = match board {
            BoardProfile::Tewa1108v | BoardProfile::FiberhomeHg5382a3 => {
                let (avail, count) = match ubi::discover_ubi0() {
                    Ok((info, vols)) => (Some(info.avail_eraseblocks), vols.len()),
                    Err(_) => (None, 0),
                };
                (avail, count, install::backup_exists())
            }
            BoardProfile::SonyG3000t => {
                let devs = ubi::discover_all_ubi().unwrap_or_default();
                let count: usize = devs.iter().map(|d| d.volumes.len()).sum();
                let avail = devs.first().map(|d| d.info.avail_eraseblocks);
                (avail, count, g3000t::live::backup_exists())
            }
        };
        let mut response = Json(StatusResponse {
            version: env!("CARGO_PKG_VERSION").to_string(),
            build: env!("BUILD_STAMP").to_string(),
            board: board.cli_id().to_string(),
            kernel: install::kernel_release().unwrap_or_else(|| "unknown".to_string()),
            backup_exists,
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
                    "{} is a gluebi UBI mirror; download it via /backup/ubi/{{dev}}/{{vol_id}} instead",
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

    async fn download_ubi_dev(Path((dev_index, vol_id)): Path<(u32, i32)>) -> Response {
        let (_, volumes) = match ubi::discover_ubi(dev_index) {
            Ok(v) => v,
            Err(e) => return text_response(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
        let Some(vol) = volumes.into_iter().find(|v| v.vol_id == vol_id) else {
            return text_response(StatusCode::NOT_FOUND, "UBI volume not found");
        };
        if let Err(e) = ubi::ensure_vol_node(dev_index, vol_id) {
            return text_response(StatusCode::INTERNAL_SERVER_ERROR, e);
        }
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
            download_name(&vol.name, &format!("ubi{dev_index}_{}", vol.vol_id))
        );
        file_response(file, vol.data_bytes, disposition)
    }

    async fn download_ubi(Path(vol_id): Path<i32>) -> Response {
        download_ubi_dev(Path((0, vol_id))).await
    }

    async fn download_pre_flash(State(state): State<Arc<AppState>>) -> Response {
        let (path, fname) = match state.board {
            BoardProfile::Tewa1108v | BoardProfile::FiberhomeHg5382a3 => {
                (install::BACKUP_PATH, install::backup_filename(state.board))
            }
            BoardProfile::SonyG3000t => (
                g3000t::G3000T_MTD0_BACKUP_PATH,
                "g3000t-mtd0-backup.bin".to_string(),
            ),
        };
        let Ok(meta) = tokio::fs::metadata(path).await else {
            return text_response(
                StatusCode::NOT_FOUND,
                "No pre-flash backup yet; it is created when migration starts",
            );
        };
        let file = match tokio::fs::File::open(path).await {
            Ok(f) => f,
            Err(e) => {
                return text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Opening {path} failed: {e}"),
                );
            }
        };
        let disposition = format!("attachment; filename=\"{fname}\"");
        file_response(file, meta.len(), disposition)
    }

    async fn download_pre_flash_part(Path(part): Path<String>) -> Response {
        let (path, fname) = match part.as_str() {
            "mtd0" => (g3000t::G3000T_MTD0_BACKUP_PATH, "g3000t-mtd0-backup.bin"),
            "mtd2" => (g3000t::G3000T_MTD2_BACKUP_PATH, "g3000t-mtd2-backup.bin"),
            "mtd12" => (g3000t::G3000T_MTD12_BACKUP_PATH, "g3000t-mtd12-backup.bin"),
            _ => return text_response(StatusCode::NOT_FOUND, "Unknown pre-flash backup slot"),
        };
        let Ok(meta) = tokio::fs::metadata(path).await else {
            return text_response(StatusCode::NOT_FOUND, format!("{path} not found"));
        };
        let file = match tokio::fs::File::open(path).await {
            Ok(f) => f,
            Err(e) => {
                return text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Opening {path} failed: {e}"),
                );
            }
        };
        file_response(file, meta.len(), format!("attachment; filename=\"{fname}\""))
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
                "Gluebi MTD mirrors are skipped; use /api/sha256/ubi/{dev}/{vol_id}",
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

    async fn sha256_ubi_dev(Path((dev_index, vol_id)): Path<(u32, i32)>) -> Response {
        let (_, volumes) = match ubi::discover_ubi(dev_index) {
            Ok(v) => v,
            Err(e) => return json_message(StatusCode::INTERNAL_SERVER_ERROR, false, e),
        };
        let Some(vol) = volumes.into_iter().find(|v| v.vol_id == vol_id) else {
            return json_message(StatusCode::NOT_FOUND, false, "UBI volume not found");
        };
        let path = vol.path.clone();
        let size = vol.data_bytes;
        let name = vol.name.clone();
        match tokio::task::spawn_blocking(move || {
            ubi::ensure_vol_node(dev_index, vol_id)
                .map_err(std::io::Error::other)?;
            ubi::sha256_volume(&path, size)
        })
        .await
        {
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
        sha256_ubi_dev(Path((0, vol_id))).await
    }

    async fn api_flash(State(state): State<Arc<AppState>>, mut multipart: Multipart) -> Response {
        let mut upload = None;
        let mut stage1 = None;
        let mut factory = None;
        let mut force_otp = false;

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
            match field.name() {
                Some("image") => match field.bytes().await {
                    Ok(data) if !data.is_empty() => upload = Some(data.to_vec()),
                    Ok(_) => {}
                    Err(e) => {
                        return json_message(
                            StatusCode::BAD_REQUEST,
                            false,
                            format!("Reading uploaded u-boot.bin failed: {e}"),
                        );
                    }
                },
                Some("factory") => match field.bytes().await {
                    Ok(data) if !data.is_empty() => factory = Some(data.to_vec()),
                    Ok(_) => {}
                    Err(e) => {
                        return json_message(
                            StatusCode::BAD_REQUEST,
                            false,
                            format!("Reading uploaded factory.bin failed: {e}"),
                        );
                    }
                },
                Some("stage1") => match field.bytes().await {
                    Ok(data) if !data.is_empty() => stage1 = Some(data.to_vec()),
                    Ok(_) => {}
                    Err(e) => {
                        return json_message(
                            StatusCode::BAD_REQUEST,
                            false,
                            format!("Reading uploaded stage1.bin failed: {e}"),
                        );
                    }
                },
                Some("force_otp_unverified") => {
                    if let Ok(text) = field.text().await {
                        force_otp = matches!(text.trim(), "1" | "true" | "on" | "yes");
                    }
                }
                _ => {}
            }
        }

        let Some(upload) = upload.filter(|d| !d.is_empty()) else {
            return json_message(
                StatusCode::BAD_REQUEST,
                false,
                "Select u-boot.bin first",
            );
        };
        // A bootfs1 FIT (ATF + our U-Boot + fdt) is the direct-bootfs1 payload: write it
        // into the existing `bootfs1` UBI volume (needs factory.bin) instead of the
        // chain-load install path.
        let is_direct_fit = match bcm685xx_migration_tools::image::detect_bootfs1_fit(&upload) {
            Ok(v) => v.is_some(),
            Err(e) => {
                return json_message(StatusCode::BAD_REQUEST, false, e);
            }
        };
        if is_direct_fit {
            let Some(factory) = factory.filter(|d| !d.is_empty()) else {
                return json_message(
                    StatusCode::BAD_REQUEST,
                    false,
                    "bootfs1 FIT detected: also upload factory.bin (64 KiB) - direct-bootfs1 mode needs it",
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
            let res = tokio::task::spawn_blocking(move || {
                // OEM Linux layout still has `ipg` -> stage-1 (keeps active rootfs1/felix1,
                // leaves loader uEnv + 164M mtdparts alone); otherwise (OpenWrt/initramfs
                // 253 MiB layout) do the full clean rebuild.
                let oem_layout = mtd::discover_partitions()
                    .map(|p| p.iter().any(|x| x.name == "ipg"))
                    .unwrap_or(false);
                if oem_layout {
                    install::install_hg_stage1(&upload, None, &factory, false)
                } else {
                    install::install_hg_full(&upload, None, &factory)
                }
            })
            .await;
            BUSY.store(false, Ordering::Release);
            return match res {
                Ok(Ok(message)) => {
                    let mut r = Json(DirectMessage {
                        ok: true,
                        direct: true,
                        message,
                    })
                    .into_response();
                    no_store(&mut r);
                    r
                }
                Ok(Err(err)) => json_message(StatusCode::BAD_REQUEST, false, err),
                Err(err) => json_message(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    false,
                    format!("Direct-bootfs1 task exited unexpectedly: {err}"),
                ),
            };
        }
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

        let board = state.board;
        let resp = match board {
            BoardProfile::Tewa1108v | BoardProfile::FiberhomeHg5382a3 => {
                let res =
                    tokio::task::spawn_blocking(move || install::install_for_board(board, &upload))
                        .await;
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
            BoardProfile::SonyG3000t => {
                let res = tokio::task::spawn_blocking(move || {
                    g3000t::live::install(&upload, stage1.as_deref(), force_otp)
                })
                .await;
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
                        format!("G3000T migration task exited unexpectedly: {err}"),
                    ),
                }
            }
        };
        BUSY.store(false, Ordering::Release);
        resp
    }

    async fn api_rollback(State(state): State<Arc<AppState>>) -> Response {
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
        let resp = match state.board {
            BoardProfile::Tewa1108v | BoardProfile::FiberhomeHg5382a3 => {
                let res = tokio::task::spawn_blocking(install::rollback).await;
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
            BoardProfile::SonyG3000t => {
                let res = tokio::task::spawn_blocking(g3000t::live::rollback).await;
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
                        format!("G3000T rollback task exited unexpectedly: {err}"),
                    ),
                }
            }
        };
        BUSY.store(false, Ordering::Release);
        resp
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

    fn parse_u32_hex_or_dec(s: &str) -> Result<u32, String> {
        if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            u32::from_str_radix(hex, 16).map_err(|_| format!("Invalid hex integer: {s}"))
        } else {
            s.parse::<u32>()
                .map_err(|_| format!("Invalid integer: {s}"))
        }
    }

    fn parse_args() -> Result<Command, String> {
        let mut listen = "0.0.0.0:3333".to_string();
        let mut board: Option<BoardProfile> = None;
        let mut check = false;
        let mut dry_run = false;
        let mut uninstall = false;
        let mut install_path: Option<PathBuf> = None;
        let mut hg_stage1_uboot: Option<PathBuf> = None;
        let mut hg_full_uboot: Option<PathBuf> = None;
        let mut openwrt_path: Option<PathBuf> = None;
        let mut factory_path: Option<PathBuf> = None;
        let mut trial_once = false;
        let mut gen_final_loader: Option<(PathBuf, PathBuf)> = None;
        let mut mode_cookie: Option<(u32, &'static str)> = None;
        let mut rescue_hg_udp_mode: Option<String> = None;
        let mut rescue_loader_path: Option<PathBuf> = None;
        let mut rescue_target = hg_udp_rescue::FHBD_DEFAULT_TARGET.to_string();
        let mut rescue_hwcfg = hg_udp_rescue::FHBD_HWCFG_HG5382A3;
        let mut rescue_rounds = 3u32;
        let mut rescue_delay_ms = 3u64;
        let mut stage1_path: Option<PathBuf> = None;
        let mut force_otp_unverified = false;
        let mut no_reboot = false;
        let mut set_bootflag: Option<BootflagAction> = None;

        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--listen" => {
                    listen = args
                        .next()
                        .ok_or_else(|| "--listen requires <addr:port>".to_string())?;
                }
                "--board" => {
                    let b = args.next().ok_or_else(|| {
                        "--board requires <tewa-1108v|fiberhome-hg5382a3|sony-g3000t>".to_string()
                    })?;
                    board = Some(BoardProfile::from_cli_str(&b)?);
                }
                "--check" => check = true,
                "--dry-run" => dry_run = true,
                "--install" => {
                    let p = args
                        .next()
                        .ok_or_else(|| "--install requires <u-boot.bin>".to_string())?;
                    install_path = Some(PathBuf::from(p));
                }
                "--install-hg-stage1" => {
                    let p = args
                        .next()
                        .ok_or_else(|| "--install-hg-stage1 requires <u-boot.bin>".to_string())?;
                    hg_stage1_uboot = Some(PathBuf::from(p));
                }
                "--install-hg-full" => {
                    let p = args
                        .next()
                        .ok_or_else(|| "--install-hg-full requires <u-boot.bin>".to_string())?;
                    hg_full_uboot = Some(PathBuf::from(p));
                }
                "--openwrt" => {
                    let p = args
                        .next()
                        .ok_or_else(|| "--openwrt requires <sysupgrade.itb>".to_string())?;
                    openwrt_path = Some(PathBuf::from(p));
                }
                "--factory" => {
                    let p = args
                        .next()
                        .ok_or_else(|| "--factory requires <factory.bin>".to_string())?;
                    factory_path = Some(PathBuf::from(p));
                }
                "--trial-once" => trial_once = true,
                "--gen-final-loader" => {
                    let inp = args.next().ok_or_else(|| {
                        "--gen-final-loader requires <in-loader.bin> <out-loader.bin>".to_string()
                    })?;
                    let outp = args.next().ok_or_else(|| {
                        "--gen-final-loader requires <in-loader.bin> <out-loader.bin>".to_string()
                    })?;
                    gen_final_loader = Some((PathBuf::from(inp), PathBuf::from(outp)));
                }
                "--boot-trial-once" => mode_cookie = Some((ubi::MODE_TRIAL_ONCE, "TRY1")),
                "--activate" => mode_cookie = Some((ubi::MODE_CUSTOM, "CUSTOM (0)")),
                "--return-to-stock" => mode_cookie = Some((ubi::MODE_STOCK_PERM, "STOK")),
                "--rescue-hg-udp" => {
                    let m = args.next().ok_or_else(|| {
                        "--rescue-hg-udp requires <shell|restore|probe>".to_string()
                    })?;
                    rescue_hg_udp_mode = Some(m);
                }
                "--loader" => {
                    let p = args
                        .next()
                        .ok_or_else(|| "--loader requires <loader-2mib.bin>".to_string())?;
                    rescue_loader_path = Some(PathBuf::from(p));
                }
                "--target" => {
                    rescue_target = args
                        .next()
                        .ok_or_else(|| "--target requires <ip:port>".to_string())?;
                }
                "--hwcfg" => {
                    let v = args
                        .next()
                        .ok_or_else(|| "--hwcfg requires <hex|dec>".to_string())?;
                    rescue_hwcfg = parse_u32_hex_or_dec(&v)?;
                }
                "--rounds" => {
                    let v = args
                        .next()
                        .ok_or_else(|| "--rounds requires <count>".to_string())?;
                    rescue_rounds = v
                        .parse::<u32>()
                        .map_err(|_| format!("Invalid --rounds value: {v}"))?;
                }
                "--delay-ms" => {
                    let v = args
                        .next()
                        .ok_or_else(|| "--delay-ms requires <ms>".to_string())?;
                    rescue_delay_ms = v
                        .parse::<u64>()
                        .map_err(|_| format!("Invalid --delay-ms value: {v}"))?;
                }
                "--stage1" => {
                    let p = args
                        .next()
                        .ok_or_else(|| "--stage1 requires <stage1.bin>".to_string())?;
                    stage1_path = Some(PathBuf::from(p));
                }
                "--force-otp-unverified" => force_otp_unverified = true,
                "--set-bootflag" => {
                    let mode = args.next().ok_or_else(|| {
                        "--set-bootflag requires <slot1|slot2|try1|try2>".to_string()
                    })?;
                    set_bootflag = Some(BootflagAction::from_cli_str(&mode)?);
                }
                "--uninstall" => uninstall = true,
                "--no-reboot" => no_reboot = true,
                "--version" | "-V" => {
                    println!("{}", build_identity());
                    std::process::exit(0);
                }
                "--help" | "-h" => {
                    println!(
                        "usage: bcm685xx-migration-tools [options]\n\n  \
                         --board <profile>              force board (tewa-1108v | fiberhome-hg5382a3 | sony-g3000t; default auto)\n  \
                         --listen <addr:port>           start Web wizard (default 0.0.0.0:3333)\n  \
                         --check                        inspect MTD/NVRAM/loader/bootflag/UBI state (read-only)\n  \
                         --dry-run [u-boot.bin]         validate image & plan without writing\n  \
                         --install <u-boot.bin>         install unified U-Boot (Web recovery + return-to-stock)\n  \
                         --install-hg-stage1 <uboot>    (HG5382A3 OEM) safe Stage-1 install (needs --factory; --openwrt needed unless <uboot> is a bootfs1 FIT; optional --trial-once)\n  \
                         --install-hg-full <uboot>      (HG5382A3 OpenWrt/initramfs) full 253 MiB clean rebuild (needs --factory; --openwrt needed unless <uboot> is a bootfs1 FIT)\n  \
                         --gen-final-loader <in> <out>  (offline) generate 253 MiB 3-part HG5382A3 loader image\n  \
                         --boot-trial-once              write TRY1 cookie to uboot_mode (one-shot trial)\n  \
                         --activate                     write 0 cookie to uboot_mode (permanent custom U-Boot)\n  \
                         --return-to-stock              write STOK cookie to uboot_mode (return to OEM firmware)\n  \
                         --rescue-hg-udp <mode>         (offline PC) HG5382A3 OEM UDP 13456 FHBD rescue (shell|restore|probe)\n                                        options: --loader <2mib.bin> --target <ip:13456> --hwcfg <0x7d> --rounds <3> --delay-ms <3>\n  \
                         --stage1 <stage1.bin>          (Sony G3000T) unsecure mtd0 Stage-1 (splices live NVRAM)\n  \
                         --force-otp-unverified         (Sony G3000T) proceed when /dev/otp cannot be auto-verified\n  \
                         --set-bootflag <mode>          (Sony G3000T) safely set mtd12 bootflag (slot1|slot2|try1|try2)\n  \
                         --uninstall                    restore stock boot path (PEB 5->2 or G3000T rollback)\n  \
                         --no-reboot                    do not reboot after --install*\n  \
                         --version                      print version and build stamp"
                    );
                    std::process::exit(0);
                }
                other if dry_run && install_path.is_none() && !other.starts_with('-') => {
                    install_path = Some(PathBuf::from(other));
                }
                _ => return Err(format!("Unknown argument: {arg}")),
            }
        }

        if let Some(mode) = rescue_hg_udp_mode {
            return Ok(Command::RescueHgUdp {
                mode,
                loader: rescue_loader_path,
                target: rescue_target,
                hwcfg: rescue_hwcfg,
                rounds: rescue_rounds,
                delay_ms: rescue_delay_ms,
            });
        }
        if let Some((input, output)) = gen_final_loader {
            return Ok(Command::GenFinalLoader { input, output });
        }
        if let Some((cookie, label)) = mode_cookie {
            return Ok(Command::SetModeCookie { cookie, label });
        }
        if let Some(action) = set_bootflag {
            return Ok(Command::SetBootflag { action });
        }
        if check {
            return Ok(Command::Check { board });
        }
        if dry_run {
            return Ok(Command::DryRun {
                board,
                uboot: install_path,
                stage1: stage1_path,
                force_otp_unverified,
            });
        }
        if uninstall {
            if install_path.is_some() || hg_stage1_uboot.is_some() || hg_full_uboot.is_some() {
                return Err("--uninstall cannot be combined with --install*".to_string());
            }
            return Ok(Command::Uninstall { board });
        }
        if let Some(uboot) = hg_stage1_uboot {
            let factory = factory_path
                .ok_or_else(|| "--install-hg-stage1 requires --factory <factory.bin>".to_string())?;
            return Ok(Command::InstallHgStage1 {
                uboot,
                openwrt: openwrt_path,
                factory,
                trial_once,
                no_reboot,
            });
        }
        if let Some(uboot) = hg_full_uboot {
            let factory = factory_path
                .ok_or_else(|| "--install-hg-full requires --factory <factory.bin>".to_string())?;
            return Ok(Command::InstallHgFull {
                uboot,
                openwrt: openwrt_path,
                factory,
                no_reboot,
            });
        }
        if let Some(uboot) = install_path {
            return Ok(Command::Install {
                board,
                uboot,
                stage1: stage1_path,
                force_otp_unverified,
                no_reboot,
            });
        }
        Ok(Command::Serve { listen, board })
    }

    pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
        let cmd = parse_args()?;
        println!("{}", build_identity());
        match cmd {
            Command::RescueHgUdp {
                mode,
                loader,
                target,
                hwcfg,
                rounds,
                delay_ms,
            } => {
                let img = match mode.as_str() {
                    "probe" => hg_udp_rescue::build_safe_probe_image(hwcfg)?,
                    "shell" => {
                        let p = loader.ok_or_else(|| {
                            "--rescue-hg-udp shell requires --loader <loader-2mib.bin>".to_string()
                        })?;
                        let raw = std::fs::read(&p)
                            .map_err(|e| format!("Reading {} failed: {e}", p.display()))?;
                        hg_udp_rescue::build_loader_shell_image(&raw, hwcfg)?
                    }
                    "restore" => {
                        let p = loader.ok_or_else(|| {
                            "--rescue-hg-udp restore requires --loader <loader-2mib.bin>".to_string()
                        })?;
                        let raw = std::fs::read(&p)
                            .map_err(|e| format!("Reading {} failed: {e}", p.display()))?;
                        hg_udp_rescue::build_loader_uenv_restore_image(&raw, hwcfg)?
                    }
                    other => {
                        return Err(format!(
                            "Unknown --rescue-hg-udp mode '{other}' (expected shell | restore | probe)"
                        )
                        .into());
                    }
                };
                let sent = hg_udp_rescue::send_fhbd_image(&target, hwcfg, &img, rounds, delay_ms)?;
                println!("Done: sent {sent} FHBD UDP datagrams to {target}.");
                Ok(())
            }
            Command::GenFinalLoader { input, output } => {
                let msg = install::gen_final_hg_loader(&input, &output)?;
                println!("{msg}");
                Ok(())
            }
            Command::SetModeCookie { cookie, label } => {
                if unsafe { libc::geteuid() } != 0 {
                    return Err("Setting uboot_mode cookie requires root privileges".into());
                }
                let all_mtd = mtd::discover_partitions()
                    .map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
                let _fh_unlock = mtd::FhMtdUnlockGuard::unlock_named(&all_mtd, &["image"])?;
                let (vol_name, vol_id) = ubi::write_mode_cookie(cookie)?;
                println!("Wrote mode cookie {label} (0x{cookie:08x}) to {vol_name} (ubi0_{vol_id}).");
                Ok(())
            }
            Command::SetBootflag { action } => {
                let report = g3000t::live::set_bootflag(action)?;
                println!("{}", report.message);
                Ok(())
            }
            Command::Check { board } => {
                let profile = BoardProfile::detect_live(board)?;
                match profile {
                    BoardProfile::Tewa1108v | BoardProfile::FiberhomeHg5382a3 => {
                        print!("{}", install::check_system(profile)?)
                    }
                    BoardProfile::SonyG3000t => print!("{}", g3000t::live::check_system()?),
                }
                Ok(())
            }
            Command::DryRun {
                board,
                uboot,
                stage1,
                force_otp_unverified,
            } => {
                let profile = BoardProfile::detect_live(board)?;
                let uboot_data = match uboot {
                    Some(p) => Some(std::fs::read(&p).map_err(|e| {
                        format!("Reading {} failed: {e}", p.display())
                    })?),
                    None => None,
                };
                match profile {
                    BoardProfile::Tewa1108v | BoardProfile::FiberhomeHg5382a3 => {
                        print!("{}", install::dry_run(profile, uboot_data.as_deref())?);
                    }
                    BoardProfile::SonyG3000t => {
                        let stage1_data = match stage1 {
                            Some(p) => Some(std::fs::read(&p).map_err(|e| {
                                format!("Reading {} failed: {e}", p.display())
                            })?),
                            None => None,
                        };
                        print!(
                            "{}",
                            g3000t::live::dry_run(
                                uboot_data.as_deref(),
                                stage1_data.as_deref(),
                                force_otp_unverified
                            )?
                        );
                    }
                }
                Ok(())
            }
            Command::InstallHgStage1 {
                uboot,
                openwrt,
                factory,
                trial_once,
                no_reboot,
            } => {
                let uboot_data = std::fs::read(&uboot)
                    .map_err(|e| format!("Reading {} failed: {e}", uboot.display()))?;
                let owrt_data = match &openwrt {
                    Some(p) => Some(
                        std::fs::read(p)
                            .map_err(|e| format!("Reading {} failed: {e}", p.display()))?,
                    ),
                    None => None,
                };
                let fac_data = std::fs::read(&factory)
                    .map_err(|e| format!("Reading {} failed: {e}", factory.display()))?;
                let msg = install::install_hg_stage1(
                    &uboot_data,
                    owrt_data.as_deref(),
                    &fac_data,
                    trial_once,
                )?;
                print!("{msg}");
                if no_reboot {
                    println!("--no-reboot specified; reboot manually when ready.");
                } else {
                    println!("Rebooting in 2 seconds...");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    do_reboot_now()?;
                }
                Ok(())
            }
            Command::InstallHgFull {
                uboot,
                openwrt,
                factory,
                no_reboot,
            } => {
                let uboot_data = std::fs::read(&uboot)
                    .map_err(|e| format!("Reading {} failed: {e}", uboot.display()))?;
                let owrt_data = match &openwrt {
                    Some(p) => Some(
                        std::fs::read(p)
                            .map_err(|e| format!("Reading {} failed: {e}", p.display()))?,
                    ),
                    None => None,
                };
                let fac_data = std::fs::read(&factory)
                    .map_err(|e| format!("Reading {} failed: {e}", factory.display()))?;
                let msg = install::install_hg_full(&uboot_data, owrt_data.as_deref(), &fac_data)?;
                print!("{msg}");
                if no_reboot {
                    println!("--no-reboot specified; reboot manually when ready.");
                } else {
                    println!("Rebooting in 2 seconds...");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    do_reboot_now()?;
                }
                Ok(())
            }
            Command::Install {
                board,
                uboot,
                stage1,
                force_otp_unverified,
                no_reboot,
            } => {
                let profile = BoardProfile::detect_live(board)?;
                let uboot_data = std::fs::read(&uboot)
                    .map_err(|e| format!("Reading {} failed: {e}", uboot.display()))?;
                match profile {
                    BoardProfile::Tewa1108v | BoardProfile::FiberhomeHg5382a3 => {
                        let report = install::install_for_board(profile, &uboot_data)?;
                        println!("{}", report.message);
                        println!("U-Boot SHA-256: {}", report.uboot_sha256);
                        println!("Backup SHA-256: {}", report.backup_sha256);
                    }
                    BoardProfile::SonyG3000t => {
                        let stage1_data = match stage1 {
                            Some(p) => Some(std::fs::read(&p).map_err(|e| {
                                format!("Reading {} failed: {e}", p.display())
                            })?),
                            None => None,
                        };
                        let report = g3000t::live::install(
                            &uboot_data,
                            stage1_data.as_deref(),
                            force_otp_unverified,
                        )?;
                        println!("{}", report.message);
                        println!("U-Boot SHA-256: {}", report.uboot_sha256);
                        println!("filestruct_cfe SHA-256: {}", report.filestruct_cfe_sha256);
                        println!("mtd0 backup SHA-256: {}", report.mtd0_backup_sha256);
                        println!("mtd2 backup SHA-256: {}", report.mtd2_backup_sha256);
                        println!("mtd12 backup SHA-256: {}", report.mtd12_backup_sha256);
                    }
                }
                if no_reboot {
                    println!("--no-reboot specified; reboot manually when ready.");
                } else {
                    println!("Rebooting in 2 seconds...");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    do_reboot_now()?;
                }
                Ok(())
            }
            Command::Uninstall { board } => {
                let profile = BoardProfile::detect_live(board)?;
                match profile {
                    BoardProfile::Tewa1108v | BoardProfile::FiberhomeHg5382a3 => {
                        let report = install::uninstall()?;
                        println!("{}", report.message);
                    }
                    BoardProfile::SonyG3000t => {
                        let report = g3000t::live::rollback()?;
                        println!("{}", report.message);
                    }
                }
                Ok(())
            }
            Command::Serve { listen, board } => {
                let profile =
                    BoardProfile::detect_live(board).unwrap_or(BoardProfile::Tewa1108v);
                if unsafe { libc::geteuid() } != 0 {
                    eprintln!("warning: not running as root; flashing and rollback will be refused");
                }
                let state = Arc::new(AppState { board: profile });
                let app = Router::new()
                    .route("/", get(index))
                    .route("/api/status", get(api_status))
                    .route("/backup/pre-flash", get(download_pre_flash))
                    .route("/backup/pre-flash/{part}", get(download_pre_flash_part))
                    .route("/backup/mtd/{index}", get(download_mtd))
                    .route("/backup/ubi/{vol_id}", get(download_ubi))
                    .route("/backup/ubi/{dev}/{vol_id}", get(download_ubi_dev))
                    .route("/api/sha256/mtd/{index}", get(sha256_mtd))
                    .route("/api/sha256/ubi/{vol_id}", get(sha256_ubi))
                    .route("/api/sha256/ubi/{dev}/{vol_id}", get(sha256_ubi_dev))
                    .route("/api/flash", post(api_flash))
                    .route("/api/rollback", post(api_rollback))
                    .route("/api/reboot", post(api_reboot))
                    .with_state(state)
                    .layer(DefaultBodyLimit::max(MAX_UPLOAD_SIZE));
                let listener = tokio::net::TcpListener::bind(&listen).await?;
                println!(
                    "{} migration tools listening on http://{listen}",
                    profile.display_name()
                );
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

        #[test]
        fn multi_ubi_table_renders_g3000t_devices() {
            let d0 = ubi::UbiDeviceInfo {
                dev_index: 0,
                dev_path: PathBuf::from("/dev/ubi0"),
                info: ubi::UbiInfo {
                    leb_size: 126_976,
                    avail_eraseblocks: 10,
                    total_eraseblocks: 400,
                    bad_peb_count: 0,
                    mtd_num: Some(10),
                },
                volumes: vec![ubi::UbiVolume {
                    vol_id: 10,
                    name: "filestruct_full.bin".to_string(),
                    vol_type: "static".to_string(),
                    data_bytes: 3_138_928,
                    reserved_ebs: 25,
                    path: PathBuf::from("/dev/ubi0_10"),
                }],
            };
            let d2 = ubi::UbiDeviceInfo {
                dev_index: 2,
                dev_path: PathBuf::from("/dev/ubi2"),
                info: ubi::UbiInfo {
                    leb_size: 126_976,
                    avail_eraseblocks: 5,
                    total_eraseblocks: 40,
                    bad_peb_count: 0,
                    mtd_num: Some(14),
                },
                volumes: vec![ubi::UbiVolume {
                    vol_id: 0,
                    name: "sc_ft_data".to_string(),
                    vol_type: "dynamic".to_string(),
                    data_bytes: 2_793_472,
                    reserved_ebs: 32,
                    path: PathBuf::from("/dev/ubi2_0"),
                }],
            };
            let html = multi_ubi_table_html(&[d0, d2]);
            assert!(html.contains("/backup/ubi/0/10"));
            assert!(html.contains("/backup/ubi/2/0"));
            assert!(html.contains("sc_ft_data"));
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
