use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use eframe::egui::{self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, RichText, Stroke, Vec2};

use crate::engine::{
    compress_path, extract_archive, inspect_archive, mode_name, search_archive_rag, ArchivePreview,
    MODE_FASTCDC, MODE_HIERARCHICAL_LZMA2, MODE_LZMA2, MODE_STORE,
};
use crate::rag::RagSearchHit;
use crate::shell;
use crate::updater::{self, UpdateInfo};

#[derive(Debug, Clone)]
pub enum StartupAction {
    None,
    OpenArchive(PathBuf),
    CompressHere(PathBuf),
    ExtractHere(PathBuf),
}

enum WorkerMsg {
    Progress(f32, String),
    Log(String),
    CompressDone {
        summary: String,
        output_dir: PathBuf,
        archive_path: PathBuf,
    },
    ExtractDone {
        summary: String,
        output_dir: PathBuf,
    },
    PreviewLoaded(ArchivePreview),
    RagSearchDone(Vec<RagSearchHit>),
    UpdateChecked(UpdateInfo),
    UpdateError(String),
    Error(String),
}

fn format_bytes(b: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let bf = b as f64;
    if bf >= GB {
        format!("{:.2} GB", bf / GB)
    } else if bf >= MB {
        format!("{:.2} MB", bf / MB)
    } else if bf >= KB {
        format!("{:.1} KB", bf / KB)
    } else {
        format!("{b} B")
    }
}

fn open_in_explorer(dir: &Path) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer").arg(dir).spawn();
    }
}

fn configure_korean_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let candidates = [
        r"C:\Windows\Fonts\malgun.ttf",
        r"C:\Windows\Fonts\malgunsl.ttf",
        r"C:\Windows\Fonts\gulim.ttc",
        r"C:\Windows\Fonts\batang.ttc",
    ];
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("korean".to_owned(), FontData::from_owned(bytes).into());
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "korean".to_owned());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push("korean".to_owned());
            break;
        }
    }
    ctx.set_fonts(fonts);
}

fn configure_light_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::light();
    visuals.window_fill = Color32::from_rgb(245, 247, 250);
    visuals.panel_fill = Color32::from_rgb(245, 247, 250);
    visuals.widgets.noninteractive.bg_fill = Color32::WHITE;
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);
    ctx.set_visuals(visuals);
}

pub struct HZipGuiApp {
    level: u32,
    busy: bool,
    progress: f32,
    status: String,
    logs: Vec<String>,
    show_logs: bool,
    last_output_dir: Option<PathBuf>,
    preview: Option<ArchivePreview>,
    preview_search: String,
    rag_query: String,
    rag_hits: Vec<RagSearchHit>,
    shell_registered: bool,
    update_repo: String,
    update_checking: bool,
    update_installing: bool,
    update_info: Option<UpdateInfo>,
    tx: Sender<WorkerMsg>,
    rx: Receiver<WorkerMsg>,
    startup_action: Option<StartupAction>,
}

impl HZipGuiApp {
    pub fn new(cc: &eframe::CreationContext<'_>, startup_action: StartupAction) -> Self {
        configure_korean_fonts(&cc.egui_ctx);
        configure_light_theme(&cc.egui_ctx);

        let (tx, rx) = mpsc::channel();
        Self {
            level: 6,
            busy: false,
            progress: 0.0,
            status: "준비 완료 — 파일이나 폴더를 끌어다 놓거나 아래 버튼을 누르세요.".to_string(),
            logs: vec![format!(
                "HZip v{} (Rust Native) 준비 완료 — 멀티코어 솔리드 · 중복 제거 · 계층적 전처리",
                updater::CURRENT_VERSION
            )],
            show_logs: false,
            last_output_dir: None,
            preview: None,
            preview_search: String::new(),
            rag_query: String::new(),
            rag_hits: Vec::new(),
            shell_registered: shell::is_registered(),
            update_repo: updater::get_update_repo(),
            update_checking: false,
            update_installing: false,
            update_info: None,
            tx,
            rx,
            startup_action: Some(startup_action),
        }
    }

    fn start_update_check(&mut self, ctx: &egui::Context) {
        if self.update_checking || self.update_installing {
            return;
        }
        self.update_checking = true;
        let repo = self.update_repo.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        self.status = format!("업데이트 확인 중... ({repo})");
        thread::spawn(move || {
            match updater::check_for_updates(&repo) {
                Ok(info) => {
                    let _ = tx.send(WorkerMsg::UpdateChecked(info));
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::UpdateError(e));
                }
            }
            ctx_clone.request_repaint();
        });
    }

    fn start_update_install(&mut self, url: String, ctx: &egui::Context) {
        if self.update_installing {
            return;
        }
        self.update_installing = true;
        self.status = "새 버전 다운로드 및 자동 설치 중... (완료 시 자동 재실행)".to_string();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        thread::spawn(move || {
            if let Err(e) = updater::download_and_install_update(&url) {
                let _ = tx.send(WorkerMsg::UpdateError(e));
                ctx_clone.request_repaint();
            }
        });
    }

    fn push_log(&mut self, msg: String) {
        let ts = chrono::Local::now().format("%H:%M:%S");
        self.logs.push(format!("[{ts}] {msg}"));
        if self.logs.len() > 400 {
            self.logs.drain(0..100);
        }
    }

    fn start_compress(&mut self, src: PathBuf, dst: PathBuf, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.progress = 0.0;
        self.last_output_dir = None;
        self.status = format!("압축 준비 중: {}", src.display());
        let level = self.level;
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();

        thread::spawn(move || {
            let res = compress_path(
                &src,
                &dst,
                level,
                |cur, tot, msg| {
                    let pct = if tot > 0 { cur as f32 / tot as f32 } else { 1.0 };
                    let _ = tx.send(WorkerMsg::Progress(pct, msg.to_string()));
                    ctx_clone.request_repaint();
                },
                |line| {
                    let _ = tx.send(WorkerMsg::Log(line.to_string()));
                    ctx_clone.request_repaint();
                },
            );
            match res {
                Ok(stats) => {
                    let saved = (100.0 - stats.ratio_pct).max(0.0);
                    let dedup_info = if stats.dedup_count > 0 {
                        format!(" · 중복 {}개 제거", stats.dedup_count)
                    } else {
                        String::new()
                    };
                    let summary = format!(
                        "압축 완료! {} -> {} ({:.1}% 절감{}) · {:.2}초",
                        format_bytes(stats.original_size),
                        format_bytes(stats.archive_size),
                        saved,
                        dedup_info,
                        stats.elapsed_sec
                    );
                    let out_dir = dst.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
                    let _ = tx.send(WorkerMsg::CompressDone {
                        summary,
                        output_dir: out_dir,
                        archive_path: dst,
                    });
                }
                Err(err) => {
                    let _ = tx.send(WorkerMsg::Error(err));
                }
            }
            ctx_clone.request_repaint();
        });
    }

    fn start_extract(&mut self, arc: PathBuf, out_dir: PathBuf, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.progress = 0.0;
        self.last_output_dir = None;
        self.status = format!("압축 푸는 중: {}", arc.display());
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();

        thread::spawn(move || {
            let res = extract_archive(
                &arc,
                &out_dir,
                |cur, tot, msg| {
                    let pct = if tot > 0 { cur as f32 / tot as f32 } else { 1.0 };
                    let _ = tx.send(WorkerMsg::Progress(pct, msg.to_string()));
                    ctx_clone.request_repaint();
                },
                |line| {
                    let _ = tx.send(WorkerMsg::Log(line.to_string()));
                    ctx_clone.request_repaint();
                },
            );
            match res {
                Ok(stats) => {
                    let summary = format!(
                        "압축 풀기 완료! {}개 파일 ({}) SHA-256 검증 통과 · {:.2}초",
                        stats.files,
                        format_bytes(stats.total_bytes),
                        stats.elapsed_sec
                    );
                    let _ = tx.send(WorkerMsg::ExtractDone {
                        summary,
                        output_dir: out_dir,
                    });
                }
                Err(err) => {
                    let _ = tx.send(WorkerMsg::Error(err));
                }
            }
            ctx_clone.request_repaint();
        });
    }

    fn load_preview(&mut self, arc: PathBuf, ctx: &egui::Context) {
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        self.status = format!("아카이브 미리보기 불러오는 중: {}", arc.display());
        thread::spawn(move || {
            match inspect_archive(&arc) {
                Ok(prev) => {
                    let _ = tx.send(WorkerMsg::PreviewLoaded(prev));
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Error(e));
                }
            }
            ctx_clone.request_repaint();
        });
    }

    fn handle_dropped_path(&mut self, path: PathBuf, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        let is_hzip = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.eq_ignore_ascii_case("hzip"))
            .unwrap_or(false);
        if path.is_file() && is_hzip {
            self.load_preview(path, ctx);
        } else {
            // Compress directly into same folder with `.hzip` suffix
            let default_name = format!(
                "{}.hzip",
                path.file_name().and_then(|s| s.to_str()).unwrap_or("archive")
            );
            let dst = path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(default_name);
            self.start_compress(path, dst, ctx);
        }
    }

    fn poll_messages(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                WorkerMsg::Progress(p, s) => {
                    self.progress = p.clamp(0.0, 1.0);
                    self.status = s;
                }
                WorkerMsg::Log(line) => self.push_log(line),
                WorkerMsg::CompressDone {
                    summary,
                    output_dir,
                    archive_path,
                } => {
                    self.busy = false;
                    self.progress = 1.0;
                    self.status = summary.clone();
                    self.last_output_dir = Some(output_dir);
                    self.push_log(summary);
                    if let Ok(prev) = inspect_archive(&archive_path) {
                        self.preview = Some(prev);
                    }
                }
                WorkerMsg::ExtractDone {
                    summary,
                    output_dir,
                } => {
                    self.busy = false;
                    self.progress = 1.0;
                    self.status = summary.clone();
                    self.last_output_dir = Some(output_dir);
                    self.push_log(summary);
                }
                WorkerMsg::PreviewLoaded(prev) => {
                    self.status = format!(
                        "미리보기 로드됨: {} ({}개 파일, {} -> {})",
                        prev.archive_path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or(""),
                        prev.total_files,
                        format_bytes(prev.total_original_size),
                        format_bytes(prev.archive_size)
                    );
                    self.preview_search.clear();
                    self.rag_query.clear();
                    self.rag_hits.clear();
                    self.preview = Some(prev);
                }
                WorkerMsg::RagSearchDone(hits) => {
                    self.status = format!("RAG 전문 검색 완료: {}건 일치", hits.len());
                    self.rag_hits = hits;
                }
                WorkerMsg::UpdateChecked(info) => {
                    self.update_checking = false;
                    if info.is_newer {
                        self.status = format!(
                            "새 버전 v{} 출시! 상단 배너에서 바로 업데이트할 수 있습니다.",
                            info.latest_version
                        );
                        self.push_log(format!("새 버전 v{} 발견 (현재 v{})", info.latest_version, updater::CURRENT_VERSION));
                    } else {
                        self.status = format!("최신 버전입니다 (현재 v{}).", updater::CURRENT_VERSION);
                        self.push_log(format!("업데이트 확인: 이미 최신 버전 (v{})", updater::CURRENT_VERSION));
                    }
                    self.update_info = Some(info);
                }
                WorkerMsg::UpdateError(e) => {
                    self.update_checking = false;
                    self.update_installing = false;
                    self.status = format!("업데이트 알림: {e}");
                    self.push_log(format!("[업데이트] {e}"));
                }
                WorkerMsg::Error(e) => {
                    self.busy = false;
                    self.status = format!("오류: {e}");
                    self.push_log(format!("[오류] {e}"));
                }
            }
        }
    }
}

impl eframe::App for HZipGuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_messages();

        // Execute one-shot startup action (e.g., from Explorer double-click or right-click)
        if let Some(action) = self.startup_action.take() {
            match action {
                StartupAction::None => {}
                StartupAction::OpenArchive(p) => self.load_preview(p, ctx),
                StartupAction::CompressHere(p) => self.handle_dropped_path(p, ctx),
                StartupAction::ExtractHere(arc) => {
                    let stem = arc
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("extracted");
                    let out_dir = arc
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(stem);
                    self.start_extract(arc, out_dir, ctx);
                }
            }
        }

        // Handle OS Drag & Drop
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if let Some(first) = dropped.into_iter().next() {
            self.handle_dropped_path(first, ctx);
        }

        let hovering_file = ctx.input(|i| !i.raw.hovered_files.is_empty());

        let accent = Color32::from_rgb(37, 99, 235);
        let green = Color32::from_rgb(5, 150, 105);
        let purple = Color32::from_rgb(109, 40, 217);
        let text_dark = Color32::from_rgb(30, 41, 59);
        let text_muted = Color32::from_rgb(100, 116, 139);
        let border_col = Color32::from_rgb(226, 232, 240);

        egui::CentralPanel::default()
            .frame(egui::Frame::central_panel(&ctx.style()).inner_margin(18.0))
            .show(ctx, |ui| {
                // --- Header ---
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("HZip")
                            .size(24.0)
                            .strong()
                            .color(accent),
                    );
                    ui.label(
                        RichText::new(format!(
                            "v{} Rust · 멀티코어 솔리드 · 중복 제거 · 계층적 전처리",
                            updater::CURRENT_VERSION
                        ))
                        .size(11.5)
                        .color(text_muted),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let upd_label = if self.update_checking {
                            "확인 중..."
                        } else {
                            "업데이트 확인"
                        };
                        let upd_btn = egui::Button::new(RichText::new(upd_label).size(11.0).color(text_dark))
                            .fill(Color32::from_rgb(226, 232, 240))
                            .corner_radius(CornerRadius::same(6));
                        if ui.add_enabled(!self.update_checking && !self.update_installing, upd_btn).clicked() {
                            self.start_update_check(ctx);
                        }

                        let (btn_text, btn_fill) = if self.shell_registered {
                            ("✓ 탐색기 연동됨", Color32::from_rgb(220, 252, 231))
                        } else {
                            ("탐색기 우클릭 연동", Color32::from_rgb(226, 232, 240))
                        };
                        let btn = egui::Button::new(RichText::new(btn_text).size(11.0).color(text_dark))
                            .fill(btn_fill)
                            .corner_radius(CornerRadius::same(6));
                        if ui.add(btn).on_hover_text("Windows 탐색기 우클릭 메뉴(압축/풀기) 및 .hzip 더블클릭 연결을 등록/해제합니다.").clicked() {
                            if self.shell_registered {
                                match shell::unregister_shell_integration() {
                                    Ok(()) => {
                                        self.shell_registered = false;
                                        self.status = "Windows 탐색기 연동이 해제되었습니다.".to_string();
                                        self.push_log("Windows 탐색기 우클릭 메뉴 및 .hzip 연결 해제 완료".to_string());
                                    }
                                    Err(e) => self.status = format!("연동 해제 오류: {e}"),
                                }
                            } else {
                                match shell::register_shell_integration() {
                                    Ok(()) => {
                                        self.shell_registered = true;
                                        self.status = "Windows 탐색기 우클릭 메뉴 및 .hzip 더블클릭 연동 완료!".to_string();
                                        self.push_log("Windows 탐색기 우클릭 메뉴(파일/폴더 압축, .hzip 풀기) 및 더블클릭 연결 등록 완료".to_string());
                                    }
                                    Err(e) => self.status = format!("연동 등록 오류: {e}"),
                                }
                            }
                        }
                    });
                });

                // --- Update Available Banner ---
                if let Some(info) = self.update_info.clone() {
                    if info.is_newer {
                        ui.add_space(6.0);
                        egui::Frame::NONE
                            .fill(Color32::from_rgb(239, 246, 255))
                            .stroke(Stroke::new(1.0_f32, accent))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(10.0)
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "새 버전 v{} 이 출시되었습니다! (현재 v{})",
                                            info.latest_version,
                                            updater::CURRENT_VERSION
                                        ))
                                        .strong()
                                        .size(12.0)
                                        .color(accent),
                                    );
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if let Some(dl_url) = info.download_url {
                                            let install_btn = egui::Button::new(
                                                RichText::new(if self.update_installing {
                                                    "업데이트 설치 중..."
                                                } else {
                                                    "지금 자동 업데이트"
                                                })
                                                .color(Color32::WHITE)
                                                .strong()
                                                .size(11.5),
                                            )
                                            .fill(accent);
                                            if ui.add_enabled(!self.update_installing, install_btn).clicked() {
                                                self.start_update_install(dl_url, ctx);
                                            }
                                        }
                                    });
                                });
                            });
                    }
                }

                ui.add_space(10.0);

                // --- Drop Zone + Big Action Buttons Card ---
                let card_stroke = if hovering_file {
                    Stroke::new(2.0_f32, accent)
                } else {
                    Stroke::new(1.0_f32, border_col)
                };
                let card_fill = if hovering_file {
                    Color32::from_rgb(239, 246, 255)
                } else {
                    Color32::WHITE
                };

                egui::Frame::NONE
                    .fill(card_fill)
                    .stroke(card_stroke)
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(14.0)
                    .show(ui, |ui| {
                        let prompt = if hovering_file {
                            "여기에 놓으세요! (일반 파일/폴더 → 즉시 압축, .hzip → 미리보기)"
                        } else {
                            "파일·폴더를 이 창에 끌어다 놓거나(Drag & Drop), 아래 버튼을 누르세요"
                        };
                        ui.label(
                            RichText::new(prompt)
                                .size(12.5)
                                .strong()
                                .color(if hovering_file { accent } else { text_dark }),
                        );
                        ui.add_space(10.0);

                        let avail_w = ui.available_width();
                        let btn_w = ((avail_w - 24.0) / 4.0).max(100.0);
                        let btn_h = 54.0;

                        ui.add_enabled_ui(!self.busy, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;

                                let b1 = egui::Button::new(
                                    RichText::new("파일 압축\n1개 파일 -> .hzip")
                                        .size(12.5)
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(accent)
                                .min_size(Vec2::new(btn_w, btn_h));
                                if ui.add(b1).clicked() {
                                    if let Some(src) = rfd::FileDialog::new().set_title("압축할 파일 선택").pick_file() {
                                        let def = format!(
                                            "{}.hzip",
                                            src.file_name().and_then(|s| s.to_str()).unwrap_or("archive")
                                        );
                                        if let Some(dst) = rfd::FileDialog::new()
                                            .set_title("저장할 .hzip 파일 위치")
                                            .set_directory(src.parent().unwrap_or_else(|| Path::new(".")))
                                            .set_file_name(&def)
                                            .add_filter("HZip 아카이브", &["hzip"])
                                            .save_file()
                                        {
                                            self.start_compress(src, dst, ctx);
                                        }
                                    }
                                }

                                let b2 = egui::Button::new(
                                    RichText::new("폴더 압축\n솔리드 + 중복제거")
                                        .size(12.5)
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(accent)
                                .min_size(Vec2::new(btn_w, btn_h));
                                if ui.add(b2).clicked() {
                                    if let Some(src) = rfd::FileDialog::new().set_title("압축할 폴더 선택").pick_folder() {
                                        let def = format!(
                                            "{}.hzip",
                                            src.file_name().and_then(|s| s.to_str()).unwrap_or("archive")
                                        );
                                        if let Some(dst) = rfd::FileDialog::new()
                                            .set_title("저장할 .hzip 파일 위치")
                                            .set_directory(src.parent().unwrap_or_else(|| Path::new(".")))
                                            .set_file_name(&def)
                                            .add_filter("HZip 아카이브", &["hzip"])
                                            .save_file()
                                        {
                                            self.start_compress(src, dst, ctx);
                                        }
                                    }
                                }

                                let b3 = egui::Button::new(
                                    RichText::new("압축 풀기\n해제 + SHA-256 검증")
                                        .size(12.5)
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(green)
                                .min_size(Vec2::new(btn_w, btn_h));
                                if ui.add(b3).clicked() {
                                    if let Some(arc) = rfd::FileDialog::new()
                                        .set_title("해제할 .hzip 파일 선택")
                                        .add_filter("HZip 아카이브", &["hzip"])
                                        .pick_file()
                                    {
                                        if let Some(out) = rfd::FileDialog::new()
                                            .set_title("압축을 풀 폴더 선택")
                                            .set_directory(arc.parent().unwrap_or_else(|| Path::new(".")))
                                            .pick_folder()
                                        {
                                            self.start_extract(arc, out, ctx);
                                        }
                                    }
                                }

                                let b4 = egui::Button::new(
                                    RichText::new("미리보기\n.hzip 내용 확인")
                                        .size(12.5)
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(purple)
                                .min_size(Vec2::new(btn_w, btn_h));
                                if ui.add(b4).clicked() {
                                    if let Some(arc) = rfd::FileDialog::new()
                                        .set_title("미리볼 .hzip 파일 선택")
                                        .add_filter("HZip 아카이브", &["hzip"])
                                        .pick_file()
                                    {
                                        self.load_preview(arc, ctx);
                                    }
                                }
                            });
                        });

                        ui.add_space(10.0);

                        // Compression preset selector
                        ui.add_enabled_ui(!self.busy, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("압축 강도:").strong().size(12.0).color(text_dark));
                                ui.radio_value(&mut self.level, 3, "빠르게 (3)");
                                ui.radio_value(&mut self.level, 6, "보통 · 추천 (6)");
                                ui.radio_value(&mut self.level, 9, "최대 압축 (9)");
                            });
                        });
                    });

                ui.add_space(10.0);

                // --- Status & Progress Card ---
                egui::Frame::NONE
                    .fill(Color32::WHITE)
                    .stroke(Stroke::new(1.0_f32, border_col))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(12.0)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&self.status).size(12.0).color(text_dark));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if let Some(dir) = self.last_output_dir.clone() {
                                    if ui
                                        .add(
                                            egui::Button::new(RichText::new("폴더 열기").size(11.5).strong())
                                                .fill(Color32::from_rgb(226, 232, 240)),
                                        )
                                        .clicked()
                                    {
                                        open_in_explorer(&dir);
                                    }
                                }
                            });
                        });
                        ui.add_space(6.0);
                        ui.add(
                            egui::ProgressBar::new(self.progress)
                                .desired_height(14.0)
                                .show_percentage(),
                        );
                    });

                // --- Archive Preview Panel (shown when a .hzip is opened or just created) ---
                if let Some(prev) = self.preview.clone() {
                    ui.add_space(10.0);
                    let mut close_preview = false;
                    let mut extract_here_req = false;
                    let mut extract_pick_req = false;

                    egui::Frame::NONE
                        .fill(Color32::WHITE)
                        .stroke(Stroke::new(1.0_f32, border_col))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(12.0)
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let fname = prev
                                    .archive_path
                                    .file_name()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or("archive.hzip");
                                ui.label(
                                    RichText::new(format!("아카이브 미리보기: {fname}"))
                                        .strong()
                                        .size(13.0)
                                        .color(purple),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.button("닫기").clicked() {
                                        close_preview = true;
                                    }
                                    ui.add_enabled_ui(!self.busy, |ui| {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("폴더 선택해 풀기")
                                                        .color(Color32::WHITE)
                                                        .size(11.5),
                                                )
                                                .fill(green),
                                            )
                                            .clicked()
                                        {
                                            extract_pick_req = true;
                                        }
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("여기에 바로 풀기")
                                                        .color(Color32::WHITE)
                                                        .size(11.5),
                                                )
                                                .fill(accent),
                                            )
                                            .clicked()
                                        {
                                            extract_here_req = true;
                                        }
                                    });
                                });
                            });

                            let ratio = if prev.total_original_size > 0 {
                                prev.archive_size as f64 / prev.total_original_size as f64 * 100.0
                            } else {
                                100.0
                            };
                            ui.label(
                                RichText::new(format!(
                                    "v{} · 강도 {} · 파일 {}개 · 원본 {} -> 아카이브 {} ({:.2}%) · 솔리드 {}블록 · FastCDC {}청크 · 중복제거 {}개 · RAG {}문서",
                                    prev.version,
                                    prev.level,
                                    prev.total_files,
                                    format_bytes(prev.total_original_size),
                                    format_bytes(prev.archive_size),
                                    ratio,
                                    prev.solid_blocks_count,
                                    prev.cdc_chunks_count,
                                    prev.dedup_count,
                                    prev.rag_indexed_docs
                                ))
                                .size(10.8)
                                .color(text_muted),
                            );
                            ui.add_space(6.0);

                            // RAG Full-Text Search Bar (when archive has embedded RAG index)
                            if prev.rag_indexed_docs > 0 {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new("RAG 내용 검색:").strong().size(11.5).color(accent));
                                    let resp = ui.add(
                                        egui::TextEdit::singleline(&mut self.rag_query)
                                            .hint_text("압축 풀지 않고 문서 내용 키워드 검색...")
                                            .desired_width(240.0),
                                    );
                                    let enter_pressed =
                                        resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                    if ui.button("검색").clicked() || enter_pressed {
                                        let q = self.rag_query.trim().to_string();
                                        if !q.is_empty() {
                                            let arc = prev.archive_path.clone();
                                            let tx = self.tx.clone();
                                            let ctx_c = ctx.clone();
                                            self.status = format!("RAG 검색 중: \"{q}\"...");
                                            thread::spawn(move || {
                                                match search_archive_rag(&arc, &q, 10) {
                                                    Ok(hits) => {
                                                        let _ = tx.send(WorkerMsg::RagSearchDone(hits));
                                                    }
                                                    Err(e) => {
                                                        let _ = tx.send(WorkerMsg::Error(e));
                                                    }
                                                }
                                                ctx_c.request_repaint();
                                            });
                                        }
                                    }
                                    if !self.rag_hits.is_empty() && ui.button("지우기").clicked() {
                                        self.rag_hits.clear();
                                    }
                                });
                                if !self.rag_hits.is_empty() {
                                    ui.add_space(4.0);
                                    egui::ScrollArea::vertical()
                                        .id_salt("rag_hits_scroll")
                                        .max_height(110.0)
                                        .show(ui, |ui| {
                                            for (i, hit) in self.rag_hits.iter().enumerate() {
                                                ui.label(
                                                    RichText::new(format!(
                                                        "{}. {} (BM25 {:.2})",
                                                        i + 1,
                                                        hit.path,
                                                        hit.score
                                                    ))
                                                    .strong()
                                                    .size(11.0)
                                                    .color(accent),
                                                );
                                                ui.label(
                                                    RichText::new(&hit.snippet)
                                                        .size(10.5)
                                                        .color(text_muted),
                                                );
                                            }
                                        });
                                    ui.separator();
                                }
                            }

                            ui.horizontal(|ui| {
                                ui.label("검색:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.preview_search)
                                        .hint_text("파일명 또는 경로 필터...")
                                        .desired_width(260.0),
                                );
                            });
                            ui.add_space(6.0);

                            let query = self.preview_search.to_ascii_lowercase();
                            let filtered: Vec<_> = prev
                                .entries
                                .iter()
                                .filter(|e| {
                                    !e.is_dir
                                        && (query.is_empty()
                                            || e.path.to_ascii_lowercase().contains(&query))
                                })
                                .collect();

                            let max_rows = 200;
                            egui::ScrollArea::vertical()
                                .max_height(180.0)
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    egui::Grid::new("preview_grid")
                                        .num_columns(3)
                                        .striped(true)
                                        .spacing([12.0, 4.0])
                                        .show(ui, |ui| {
                                            ui.label(RichText::new("파일 경로").strong().size(11.5));
                                            ui.label(RichText::new("원본 크기").strong().size(11.5));
                                            ui.label(RichText::new("방식").strong().size(11.5));
                                            ui.end_row();

                                            for e in filtered.iter().take(max_rows) {
                                                ui.label(RichText::new(&e.path).size(11.0));
                                                ui.label(RichText::new(format_bytes(e.size)).size(11.0));
                                                let badge = if e.dedup {
                                                    ("DEDUP", Color32::from_rgb(180, 83, 9))
                                                } else if e.mode == MODE_FASTCDC {
                                                    ("FASTCDC", Color32::from_rgb(14, 116, 144))
                                                } else if e.mode == MODE_HIERARCHICAL_LZMA2 {
                                                    ("HIER+LZMA2", purple)
                                                } else if e.mode == MODE_LZMA2 {
                                                    ("LZMA2", accent)
                                                } else if e.mode == MODE_STORE {
                                                    ("STORE", text_muted)
                                                } else {
                                                    (mode_name(e.mode), text_muted)
                                                };
                                                ui.label(RichText::new(badge.0).size(10.5).strong().color(badge.1));
                                                ui.end_row();
                                            }
                                        });
                                    if filtered.len() > max_rows {
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(format!(
                                                "... 외 {}개 파일 (검색창으로 필터링하세요)",
                                                filtered.len() - max_rows
                                            ))
                                            .size(11.0)
                                            .color(text_muted),
                                        );
                                    }
                                });
                        });

                    if close_preview {
                        self.preview = None;
                    } else if extract_here_req {
                        let stem = prev
                            .archive_path
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("extracted");
                        let out = prev
                            .archive_path
                            .parent()
                            .unwrap_or_else(|| Path::new("."))
                            .join(stem);
                        self.start_extract(prev.archive_path, out, ctx);
                    } else if extract_pick_req {
                        if let Some(out) = rfd::FileDialog::new()
                            .set_title("압축을 풀 폴더 선택")
                            .set_directory(
                                prev.archive_path
                                    .parent()
                                    .unwrap_or_else(|| Path::new(".")),
                            )
                            .pick_folder()
                        {
                            self.start_extract(prev.archive_path, out, ctx);
                        }
                    }
                }

                // --- Collapsible Detail Log ---
                ui.add_space(8.0);
                let toggle_label = if self.show_logs {
                    "▲ 자세한 로그 숨기기"
                } else {
                    "▼ 자세한 로그 보기"
                };
                if ui
                    .add(egui::Button::new(RichText::new(toggle_label).size(11.5).color(text_muted)).frame(false))
                    .clicked()
                {
                    self.show_logs = !self.show_logs;
                }

                if self.show_logs {
                    ui.add_space(4.0);
                    egui::Frame::NONE
                        .fill(Color32::WHITE)
                        .stroke(Stroke::new(1.0_f32, border_col))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(8.0)
                        .show(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .max_height(150.0)
                                .stick_to_bottom(true)
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    for line in &self.logs {
                                        ui.label(
                                            RichText::new(line)
                                                .family(FontFamily::Monospace)
                                                .size(11.0)
                                                .color(text_dark),
                                        );
                                    }
                                });
                        });
                }
            });
    }
}

pub fn run_gui(startup_action: StartupAction) -> Result<(), String> {
    let icon_rgba = include_bytes!("../assets/hzip_icon_64.rgba").to_vec();
    let icon_data = std::sync::Arc::new(egui::IconData {
        rgba: icon_rgba,
        width: 64,
        height: 64,
    });

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([660.0, 560.0])
            .with_min_inner_size([560.0, 380.0])
            .with_drag_and_drop(true)
            .with_icon(icon_data),
        ..Default::default()
    };
    eframe::run_native(
        "HZip - 초고속 계층적 무손실 압축기",
        options,
        Box::new(move |cc| Ok(Box::new(HZipGuiApp::new(cc, startup_action)))),
    )
    .map_err(|e| format!("GUI 실행 오류: {e}"))
}
