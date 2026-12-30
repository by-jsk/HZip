#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod engine;
mod gui;
mod rag;
mod shell;
mod updater;

use std::path::PathBuf;
use std::process::ExitCode;

use crate::engine::{
    compress_path, extract_archive, inspect_archive, retrieve_rag_chunks, search_archive_rag,
};
use crate::gui::{run_gui, StartupAction};

#[cfg(windows)]
fn attach_parent_console() {
    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(dwProcessId: u32) -> i32;
    }
    unsafe {
        // ATTACH_PARENT_PROCESS = 0xFFFFFFFF
        AttachConsole(0xFFFF_FFFF);
    }
}

#[cfg(not(windows))]
fn attach_parent_console() {}

fn print_usage() {
    println!("HZip v2 (Rust Native) - 계층적 무손실 압축기");
    println!("사용법:");
    println!("  HZip.exe                              GUI 실행");
    println!("  HZip.exe <archive.hzip>               GUI 미리보기 열기");
    println!("  HZip.exe c <입력경로> <출력.hzip> [-l 1~9]   압축");
    println!("  HZip.exe x <아카이브.hzip> <출력폴더>        해제 및 SHA-256 검증");
    println!("  HZip.exe l <아카이브.hzip>                   내부 파일 목록 출력");
    println!("  HZip.exe search <아카이브.hzip> <질의> [-k 5] [--json]  압축 해제 없이 RAG BM25 검색");
    println!("  HZip.exe rag-chunks <아카이브.hzip> <질의> [-k 5]       RAG용 텍스트 청크 JSON 추출");
    println!("  HZip.exe update                              GitHub Releases 자동 업데이트");
}

fn main() -> ExitCode {
    updater::cleanup_old_binary();
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.is_empty() {
        return match run_gui(StartupAction::None) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }

    // Explorer context menu / file association triggers -> Launch GUI directly
    if args[0] == "--compress-here" && args.len() >= 2 {
        return match run_gui(StartupAction::CompressHere(PathBuf::from(&args[1]))) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    if args[0] == "--extract-here" && args.len() >= 2 {
        return match run_gui(StartupAction::ExtractHere(PathBuf::from(&args[1]))) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    // Single argument pointing to an existing .hzip file -> Open GUI Preview
    if args.len() == 1 {
        let p = PathBuf::from(&args[0]);
        let is_hzip = p
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.eq_ignore_ascii_case("hzip"))
            .unwrap_or(false);
        if is_hzip && p.is_file() {
            return match run_gui(StartupAction::OpenArchive(p)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            };
        }
    }

    // CLI Mode
    attach_parent_console();

    match args[0].as_str() {
        "c" => {
            if args.len() < 3 {
                print_usage();
                return ExitCode::FAILURE;
            }
            let input = PathBuf::from(&args[1]);
            let output = PathBuf::from(&args[2]);
            let mut level: u32 = 6;
            let mut i = 3;
            while i < args.len() {
                if (args[i] == "-l" || args[i] == "--level") && i + 1 < args.len() {
                    if let Ok(v) = args[i + 1].parse::<u32>() {
                        level = v.clamp(1, 9);
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            match compress_path(&input, &output, level, |_, _, _| {}, |m| println!("{m}")) {
                Ok(_) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("[오류] {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "x" => {
            if args.len() < 3 {
                print_usage();
                return ExitCode::FAILURE;
            }
            let arc = PathBuf::from(&args[1]);
            let out_dir = PathBuf::from(&args[2]);
            match extract_archive(&arc, &out_dir, |_, _, _| {}, |m| println!("{m}")) {
                Ok(_) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("[오류] {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "l" => {
            if args.len() < 2 {
                print_usage();
                return ExitCode::FAILURE;
            }
            let arc = PathBuf::from(&args[1]);
            match inspect_archive(&arc) {
                Ok(prev) => {
                    println!(
                        "HZip v{} | level={} | 파일 {}개 | 원본 {} B -> 아카이브 {} B | 솔리드 블록 {}개 | 중복 제거 {}개",
                        prev.version,
                        prev.level,
                        prev.total_files,
                        prev.total_original_size,
                        prev.archive_size,
                        prev.solid_blocks_count,
                        prev.dedup_count
                    );
                    for e in prev.entries.iter().filter(|e| !e.is_dir) {
                        println!("  {:10} {:>12} B  {}", if e.dedup { "DEDUP" } else { engine::mode_name(e.mode) }, e.size, e.path);
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("[오류] {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "search" => {
            if args.len() < 3 {
                print_usage();
                return ExitCode::FAILURE;
            }
            let arc = PathBuf::from(&args[1]);
            let query = &args[2];
            let mut top_k = 5usize;
            let mut as_json = false;
            let mut i = 3;
            while i < args.len() {
                if (args[i] == "-k" || args[i] == "--top-k") && i + 1 < args.len() {
                    if let Ok(v) = args[i + 1].parse::<usize>() {
                        top_k = v.max(1);
                    }
                    i += 2;
                } else if args[i] == "--json" {
                    as_json = true;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            match search_archive_rag(&arc, query, top_k) {
                Ok(hits) => {
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&hits).unwrap_or_default());
                    } else if hits.is_empty() {
                        println!("검색 결과가 없습니다: {query}");
                    } else {
                        for (idx, h) in hits.iter().enumerate() {
                            println!(
                                "[{}] (점수 {:.2}) {} ({} B)\n    {}",
                                idx + 1,
                                h.score,
                                h.path,
                                h.size,
                                h.snippet
                            );
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("[검색 오류] {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "rag-chunks" => {
            if args.len() < 3 {
                print_usage();
                return ExitCode::FAILURE;
            }
            let arc = PathBuf::from(&args[1]);
            let query = &args[2];
            let mut top_k = 5usize;
            let mut chunk_size = 800usize;
            let mut overlap = 100usize;
            let mut i = 3;
            while i < args.len() {
                if (args[i] == "-k" || args[i] == "--top-k") && i + 1 < args.len() {
                    if let Ok(v) = args[i + 1].parse::<usize>() {
                        top_k = v.max(1);
                    }
                    i += 2;
                } else if args[i] == "--chunk-size" && i + 1 < args.len() {
                    if let Ok(v) = args[i + 1].parse::<usize>() {
                        chunk_size = v.max(64);
                    }
                    i += 2;
                } else if args[i] == "--overlap" && i + 1 < args.len() {
                    if let Ok(v) = args[i + 1].parse::<usize>() {
                        overlap = v;
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            match retrieve_rag_chunks(&arc, query, top_k, chunk_size, overlap) {
                Ok(chunks) => {
                    println!("{}", serde_json::to_string_pretty(&chunks).unwrap_or_default());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("[RAG 오류] {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "update" => {
            let repo = updater::get_update_repo();
            println!("업데이트 확인 중... (현재 v{}, 레포: {})", updater::CURRENT_VERSION, repo);
            match updater::check_for_updates(&repo) {
                Ok(info) if info.is_newer => {
                    println!("새 버전 v{} 발견! 다운로드 및 업데이트를 시작합니다...", info.latest_version);
                    if let Some(url) = info.download_url {
                        match updater::download_and_install_update(&url) {
                            Ok(()) => ExitCode::SUCCESS,
                            Err(e) => {
                                eprintln!("[업데이트 오류] {e}");
                                ExitCode::FAILURE
                            }
                        }
                    } else {
                        eprintln!("[업데이트 오류] 릴리즈에 HZip.exe 첨부 파일이 없습니다: {}", info.html_url);
                        ExitCode::FAILURE
                    }
                }
                Ok(info) => {
                    println!("이미 최신 버전입니다 (현재 v{}, 최신 v{}).", updater::CURRENT_VERSION, info.latest_version);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("[업데이트 확인 실패] {e}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            print_usage();
            ExitCode::FAILURE
        }
    }
}
