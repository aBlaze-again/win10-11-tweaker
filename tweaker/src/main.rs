use std::io::{self, Write};
use std::process::Command;

const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const RED: &str = "\x1b[31m";
const RESET: &str = "\x1b[0m";

#[derive(Clone, Copy)]
enum Kind {
    Service,
    Task,
    RegHklm,
    RegHkcu,
}

#[derive(Clone, Copy, PartialEq)]
enum Risk {
    Safe,
    Caution,
    Danger,
}

struct Item {
    group: &'static str,
    name: &'static str,
    id: &'static str,
    value: &'static str,
    kind: Kind,
    risk: Risk,
}

#[derive(Default, Clone)]
struct Snapshot {
    svc_start: Option<String>,
    svc_running: Option<bool>,
    task_enabled: Option<bool>,
    reg_existed: Option<bool>,
    reg_value: Option<u32>,
}

#[cfg(windows)]
fn enable_ansi_colors() {
    use std::os::raw::c_void;
    use std::ptr::null_mut;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(nStdHandle: u32) -> *mut c_void;
        fn GetConsoleMode(hConsoleHandle: *mut c_void, lpMode: *mut u32) -> i32;
        fn SetConsoleMode(hConsoleHandle: *mut c_void, dwMode: u32) -> i32;
    }

    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;

    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if handle != null_mut() && handle != -1isize as *mut c_void {
            let mut mode = 0;
            if GetConsoleMode(handle, &mut mode) != 0 {
                SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            }
        }
    }
}

// Хелпер для правильного чтения вывода команд Windows (UTF-8 или UTF-16)
fn decode_output(bytes: &[u8]) -> String {
    if bytes.len() > 1 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let mut utf16 = Vec::new();
        for chunk in bytes[2..].chunks_exact(2) {
            utf16.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        String::from_utf16_lossy(&utf16)
    } else if bytes.len() % 2 == 0 && bytes.iter().skip(1).step_by(2).all(|&b| b == 0) {
        let mut utf16 = Vec::new();
        for chunk in bytes.chunks_exact(2) {
            utf16.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        String::from_utf16_lossy(&utf16)
    } else {
        String::from_utf8_lossy(bytes).to_string()
    }
}

const ITEMS: &[Item] = &[
    // ---------- Телеметрия: политики ----------
    Item { group: "Телеметрия", name: "AllowTelemetry", id: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection", value: "AllowTelemetry", kind: Kind::RegHklm, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "AllowDeviceNameInTelemetry", id: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection", value: "AllowDeviceNameInTelemetry", kind: Kind::RegHklm, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "AllowCommercialDataPipeline", id: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection", value: "AllowCommercialDataPipeline", kind: Kind::RegHklm, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "AllowDesktopAnalyticsProcessing", id: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection", value: "AllowDesktopAnalyticsProcessing", kind: Kind::RegHklm, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "AllowDiagnosticLogProcessing", id: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection", value: "AllowDiagnosticLogProcessing", kind: Kind::RegHklm, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "DisableOneSettingsDownloads", id: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection", value: "DisableOneSettingsDownloads", kind: Kind::RegHklm, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "DoNotShowFeedbackNotifications", id: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection", value: "DoNotShowFeedbackNotifications", kind: Kind::RegHklm, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "AutoLogger-Diagtrack-Listener", id: r"HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\AutoLogger-Diagtrack-Listener", value: "Start", kind: Kind::RegHklm, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "AITEnable (App Impact Telemetry)", id: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\AppCompat", value: "AITEnable", kind: Kind::RegHklm, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "DisableUAR (App Telemetry)", id: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\AppCompat", value: "DisableUAR", kind: Kind::RegHklm, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "WER Disabled (политика)", id: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting", value: "Disabled", kind: Kind::RegHklm, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "CEIPEnable (SQM)", id: r"HKLM\SOFTWARE\Policies\Microsoft\SQMClient\Windows", value: "CEIPEnable", kind: Kind::RegHklm, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "EnableActivityFeed", id: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System", value: "EnableActivityFeed", kind: Kind::RegHklm, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "PublishUserActivities", id: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System", value: "PublishUserActivities", kind: Kind::RegHklm, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "UploadUserActivities", id: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System", value: "UploadUserActivities", kind: Kind::RegHklm, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "DisableLocation", id: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors", value: "DisableLocation", kind: Kind::RegHklm, risk: Risk::Safe },

    // ---------- Телеметрия: пользовательские ----------
    Item { group: "Телеметрия", name: "AdvertisingInfo (рекламный ID)", id: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo", value: "Enabled", kind: Kind::RegHkcu, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "Input TIPC (сбор ввода)", id: r"HKCU\SOFTWARE\Microsoft\Input\TIPC", value: "Enabled", kind: Kind::RegHkcu, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "SIUF NumberOfSIUFInPeriod", id: r"HKCU\SOFTWARE\Microsoft\Siuf\Rules", value: "NumberOfSIUFInPeriod", kind: Kind::RegHkcu, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "TailoredExperiences", id: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy", value: "TailoredExperiencesWithDiagnosticDataEnabled", kind: Kind::RegHkcu, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "Start_TrackProgs", id: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced", value: "Start_TrackProgs", kind: Kind::RegHkcu, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "BingSearchEnabled", id: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Search", value: "BingSearchEnabled", kind: Kind::RegHkcu, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "CortanaConsent", id: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Search", value: "CortanaConsent", kind: Kind::RegHkcu, risk: Risk::Safe },
    Item { group: "Телеметрия", name: "ContentDeliveryAllowed", id: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", value: "ContentDeliveryAllowed", kind: Kind::RegHkcu, risk: Risk::Safe },

    // ---------- Службы ----------
    Item { group: "Службы", name: "DiagTrack (телеметрия)", id: "DiagTrack", value: "", kind: Kind::Service, risk: Risk::Safe },
    Item { group: "Службы", name: "dmwappushservice (WAP Push)", id: "dmwappushservice", value: "", kind: Kind::Service, risk: Risk::Safe },
    Item { group: "Службы", name: "WerSvc (отчёты об ошибках)", id: "WerSvc", value: "", kind: Kind::Service, risk: Risk::Safe },
    Item { group: "Службы", name: "SysMain (Superfetch)", id: "SysMain", value: "", kind: Kind::Service, risk: Risk::Caution },
    Item { group: "Службы", name: "MapsBroker (карты)", id: "MapsBroker", value: "", kind: Kind::Service, risk: Risk::Safe },
    Item { group: "Службы", name: "RetailDemo (демо-режим)", id: "RetailDemo", value: "", kind: Kind::Service, risk: Risk::Safe },
    Item { group: "Службы", name: "wisvc (Windows Insider)", id: "wisvc", value: "", kind: Kind::Service, risk: Risk::Safe },
    Item { group: "Службы", name: "DoSvc (Delivery Optimization)", id: "DoSvc", value: "", kind: Kind::Service, risk: Risk::Caution },
    Item { group: "Службы", name: "CDPSvc (Connected Devices)", id: "CDPSvc", value: "", kind: Kind::Service, risk: Risk::Caution },

    // ---------- Задачи ----------
    Item { group: "Задачи", name: "ProgramDataUpdater", id: r"\Microsoft\Windows\Application Experience\ProgramDataUpdater", value: "", kind: Kind::Task, risk: Risk::Safe },
    Item { group: "Задачи", name: "Microsoft Compatibility Appraiser", id: r"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser", value: "", kind: Kind::Task, risk: Risk::Safe },
    Item { group: "Задачи", name: "StartupAppTask", id: r"\Microsoft\Windows\Application Experience\StartupAppTask", value: "", kind: Kind::Task, risk: Risk::Safe },
    Item { group: "Задачи", name: "CEIP Consolidator", id: r"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator", value: "", kind: Kind::Task, risk: Risk::Safe },
    Item { group: "Задачи", name: "CEIP UsbCeip", id: r"\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip", value: "", kind: Kind::Task, risk: Risk::Safe },
    Item { group: "Задачи", name: "Feedback DmClient", id: r"\Microsoft\Windows\Feedback\Siuf\DmClient", value: "", kind: Kind::Task, risk: Risk::Safe },
    Item { group: "Задачи", name: "Feedback DmClientOnScenarioDownload", id: r"\Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload", value: "", kind: Kind::Task, risk: Risk::Safe },
    Item { group: "Задачи", name: "DiskDiagnosticDataCollector", id: r"\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector", value: "", kind: Kind::Task, risk: Risk::Safe },
    Item { group: "Задачи", name: "NetTrace GatherNetworkInfo", id: r"\Microsoft\Windows\NetTrace\GatherNetworkInfo", value: "", kind: Kind::Task, risk: Risk::Safe },
    Item { group: "Задачи", name: "WER QueueReporting", id: r"\Microsoft\Windows\Windows Error Reporting\QueueReporting", value: "", kind: Kind::Task, risk: Risk::Safe },

    // ---------- Утилиты ----------
    Item { group: "Утилиты", name: "Suggestions в Пуске", id: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", value: "SystemPaneSuggestionsEnabled", kind: Kind::RegHkcu, risk: Risk::Safe },
    Item { group: "Утилиты", name: "Тихая установка приложений", id: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", value: "SilentInstalledAppsEnabled", kind: Kind::RegHkcu, risk: Risk::Safe },
    Item { group: "Утилиты", name: "Подписка 338388 (советы)", id: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", value: "SubscribedContent-338388Enabled", kind: Kind::RegHkcu, risk: Risk::Safe },
    Item { group: "Утилиты", name: "Подписка 338389 (уведомления)", id: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", value: "SubscribedContent-338389Enabled", kind: Kind::RegHkcu, risk: Risk::Safe },
];

fn main() {
    // 1. ПРОГРАММНЫЙ ЗАПРОС ПРАВ (работает при двойном клике из Проводника)
    if !is_admin() {
        if let Ok(exe_path) = std::env::current_exe() {
            let path_str = exe_path.display().to_string();
            let _ = Command::new("powershell")
                .args(["-NoProfile", "-Command", &format!("Start-Process -FilePath '{}' -Verb RunAs", path_str)])
                .spawn();
        }
        return; // Закрываем текущее окно без прав
    }

    // 2. Включаем цвета
    #[cfg(windows)]
    enable_ansi_colors();

    let snapshots: Vec<Snapshot> = ITEMS.iter().map(capture_snapshot).collect();

    println!("=== Windows 11 Pro Tweaker ===");
    println!("Введите номер для переключения.");
    println!("  0 — выход | r — обновить | u — ОТКАТ к состоянию при запуске");
    println!("\nЛегенда:");
    println!("  {}Зеленый{} — Безопасно (телеметрия, реклама)", GREEN, RESET);
    println!("  {}Желтый{}  — С осторожностью (влияет на функционал)", YELLOW, RESET);
    println!("  {}Красный{}  — Опасно (не трогать без знаний)", RED, RESET);

    loop {
        print_list();
        print!("\n> ");
        let _ = io::stdout().flush();

        let mut input = String::new();
        if io::stdin().read_line(&mut input).is_err() { break; }
        let input = input.trim();

        if input == "0" { break; }
        if input.eq_ignore_ascii_case("r") { continue; }
        if input.eq_ignore_ascii_case("u") {
            do_rollback(&snapshots);
            wait_enter();
            continue;
        }

        match input.parse::<usize>() {
            Ok(n) if n >= 1 && n <= ITEMS.len() => {
                toggle(&ITEMS[n - 1], &snapshots[n - 1]);
                wait_enter();
            }
            _ => println!("Неверный ввод.\n"),
        }
    }

    pause();
}

fn pause() {
    print!("Нажмите Enter для выхода...");
    let _ = io::stdout().flush();
    let mut s = String::new();
    let _ = io::stdin().read_line(&mut s);
}

fn wait_enter() {
    print!("\nНажмите Enter для продолжения...");
    let _ = io::stdout().flush();
    let mut s = String::new();
    let _ = io::stdin().read_line(&mut s);
}

fn is_admin() -> bool {
    Command::new("net").arg("session").output().map(|o| o.status.success()).unwrap_or(false)
}

fn capture_snapshot(item: &Item) -> Snapshot {
    let mut snap = Snapshot::default();

    match item.kind {
        Kind::Service => {
            let path = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}", item.id);
            if let Ok(o) = Command::new("reg").args(["query", &path, "/v", "Start"]).output() {
                if o.status.success() {
                    let s = String::from_utf8_lossy(&o.stdout);
                    if let Some(pos) = s.find("0x") {
                        let hex: String = s[pos + 2..].chars().take_while(|c| c.is_ascii_hexdigit()).collect();
                        if let Ok(v) = u32::from_str_radix(&hex, 16) {
                            let start = match v {
                                0 => "boot", 1 => "system", 2 => "auto", 3 => "demand", 4 => "disabled", _ => "demand",
                            };
                            snap.svc_start = Some(start.to_string());
                        }
                    }
                }
            }
            if let Ok(o) = Command::new("sc").args(["query", item.id]).output() {
                if o.status.success() {
                    let s = decode_output(&o.stdout).to_uppercase();
                    if s.contains("RUNNING") || s.contains("РАБОТАЕТ") { snap.svc_running = Some(true); }
                    else if s.contains("STOPPED") || s.contains("ОСТАНОВЛЕНО") { snap.svc_running = Some(false); }
                }
            }
        }
        Kind::Task => {
            if let Ok(o) = Command::new("schtasks").args(["/Query", "/TN", item.id, "/XML"]).output() {
                if o.status.success() {
                    let s = decode_output(&o.stdout);
                    if s.contains("<Enabled>false</Enabled>") || s.contains("<Enabled>False</Enabled>") { 
                        snap.task_enabled = Some(false); 
                    } else if s.contains("<Enabled>true</Enabled>") || s.contains("<Enabled>True</Enabled>") || !s.contains("<Enabled>") { 
                        snap.task_enabled = Some(true); 
                    }
                }
            }
        }
        Kind::RegHklm | Kind::RegHkcu => {
            if let Ok(o) = Command::new("reg").args(["query", item.id, "/v", item.value]).output() {
                if o.status.success() {
                    snap.reg_existed = Some(true);
                    let s = String::from_utf8_lossy(&o.stdout);
                    if let Some(pos) = s.find("0x") {
                        let hex: String = s[pos + 2..].chars().take_while(|c| c.is_ascii_hexdigit()).collect();
                        snap.reg_value = u32::from_str_radix(&hex, 16).ok();
                    }
                } else {
                    snap.reg_existed = Some(false);
                }
            }
        }
    }
    snap
}

fn do_rollback(snapshots: &[Snapshot]) {
    println!("\n[ОТКАТ] Восстанавливаю состояние при запуске...");
    let mut ok = 0usize;
    let mut skipped = 0usize;
    for (item, snap) in ITEMS.iter().zip(snapshots.iter()) {
        if rollback(item, snap) { ok += 1; } else { skipped += 1; }
    }
    println!("[ОТКАТ] Восстановлено: {ok}, пропущено (нет снимка): {skipped}.");
    println!("[ОТКАТ] Готово. Рекомендуется перезагрузка.");
}

fn rollback(item: &Item, snap: &Snapshot) -> bool {
    match item.kind {
        Kind::Service => {
            if snap.svc_start.is_none() && snap.svc_running.is_none() { return false; }
            if let Some(start) = &snap.svc_start {
                let _ = Command::new("sc").args(["config", item.id, "start=", start.as_str()]).output();
            }
            if let Some(was_running) = snap.svc_running {
                if was_running { let _ = Command::new("sc").args(["start", item.id]).output(); }
                else { let _ = Command::new("sc").args(["stop", item.id]).output(); }
            }
            true
        }
        Kind::Task => {
            if let Some(enabled) = snap.task_enabled {
                let action = if enabled { "/Enable" } else { "/Disable" };
                let _ = Command::new("schtasks").args(["/Change", "/TN", item.id, action]).output();
                true
            } else { false }
        }
        Kind::RegHklm | Kind::RegHkcu => match snap.reg_existed {
            Some(true) => {
                if let Some(v) = snap.reg_value {
                    let vs = v.to_string();
                    let _ = Command::new("reg").args(["add", item.id, "/v", item.value, "/t", "REG_DWORD", "/d", &vs, "/f"]).output();
                }
                true
            }
            Some(false) => {
                let _ = Command::new("reg").args(["delete", item.id, "/v", item.value, "/f"]).output();
                true
            }
            None => false,
        },
    }
}

fn print_list() {
    let mut current_group = "";
    for (i, item) in ITEMS.iter().enumerate() {
        if item.group != current_group {
            current_group = item.group;
            println!("\n[{}]", current_group);
        }
        let state = get_state(item);
        
        let color = match item.risk {
            Risk::Safe => GREEN,
            Risk::Caution => YELLOW,
            Risk::Danger => RED,
        };
        
        println!("  {:>2}. [{:^3}] {}{}{}", i + 1, state, color, item.name, RESET);
    }
}

fn get_state(item: &Item) -> &'static str {
    match item.kind {
        Kind::Service => {
            let path = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}", item.id);
            if let Ok(o) = Command::new("reg").args(["query", &path, "/v", "Start"]).output() {
                if !o.status.success() { return "?"; }
                let s = String::from_utf8_lossy(&o.stdout);
                if let Some(pos) = s.find("0x") {
                    let hex: String = s[pos + 2..].chars().take_while(|c| c.is_ascii_hexdigit()).collect();
                    if let Ok(v) = u32::from_str_radix(&hex, 16) {
                        return if v == 4 { "OFF" } else { "ON" };
                    }
                }
            }
            "?"
        }
        Kind::Task => {
            if let Ok(o) = Command::new("schtasks").args(["/Query", "/TN", item.id, "/XML"]).output() {
                if !o.status.success() { return "N/A"; } // Задачи нет в системе
                let s = decode_output(&o.stdout);
                if s.contains("<Enabled>false</Enabled>") || s.contains("<Enabled>False</Enabled>") { return "OFF"; }
                if s.contains("<Enabled>true</Enabled>") || s.contains("<Enabled>True</Enabled>") || !s.contains("<Enabled>") { return "ON"; }
            }
            "?"
        }
        Kind::RegHklm | Kind::RegHkcu => {
            if let Ok(o) = Command::new("reg").args(["query", item.id, "/v", item.value]).output() {
                if !o.status.success() { return "ON"; }
                let s = String::from_utf8_lossy(&o.stdout);
                if let Some(pos) = s.find("0x") {
                    let hex: String = s[pos + 2..].chars().take_while(|c| c.is_ascii_hexdigit()).collect();
                    if let Ok(v) = u32::from_str_radix(&hex, 16) {
                        return if v == 0 { "OFF" } else { "ON" };
                    }
                }
            }
            "?"
        }
    }
}

fn toggle(item: &Item, snap: &Snapshot) {
    let state = get_state(item);
    let disable = state != "OFF";
    println!("\n{}: {} -> {}", item.name, state, if disable { "OFF" } else { "ON" });

    match item.kind {
        Kind::Service => {
            if disable {
                let _ = Command::new("sc").args(["stop", item.id]).output();
                let _ = Command::new("sc").args(["config", item.id, "start=", "disabled"]).output();
            } else {
                let start = snap.svc_start.clone().unwrap_or_else(|| match item.id {
                    "DiagTrack" | "SysMain" | "MapsBroker" | "DoSvc" => "auto".to_string(),
                    _ => "demand".to_string(),
                });
                let _ = Command::new("sc").args(["config", item.id, "start=", start.as_str()]).output();
                let should_start = snap.svc_running.unwrap_or(true);
                if should_start {
                    let _ = Command::new("sc").args(["start", item.id]).output();
                }
            }
        }
        Kind::Task => {
            let action = if disable { "/Disable" } else { "/Enable" };
            let _ = Command::new("schtasks").args(["/Change", "/TN", item.id, action]).output();
        }
        Kind::RegHklm | Kind::RegHkcu => {
            let new_val = if disable { 0 } else { snap.reg_value.unwrap_or(1) };
            let vs = new_val.to_string();
            let _ = Command::new("reg").args(["add", item.id, "/v", item.value, "/t", "REG_DWORD", "/d", &vs, "/f"]).output();
        }
    }
}