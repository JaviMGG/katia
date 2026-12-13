#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if let Err(error) = katia_lib::run() {
        eprintln!("KATIA no pudo iniciarse: {error}");
        std::process::exit(1);
    }
}
