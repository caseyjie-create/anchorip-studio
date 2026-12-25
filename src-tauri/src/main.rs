#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if let Some(code) = anchorip_studio_lib::try_handle_early_exit() {
        std::process::exit(code);
    }
    anchorip_studio_lib::run()
}
