#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod folder_dialog;
#[cfg(windows)]
mod public_ip;
#[cfg(windows)]
mod saved_inputs;
#[cfg(windows)]
mod ui;

#[cfg(windows)]
fn main() {
    if let Err(error) = ui::run() {
        ui::startup_error(&error.to_string());
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("SwiftParcel requires Windows x64.");
}
