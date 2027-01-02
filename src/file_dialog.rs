use std::path::PathBuf;

pub fn pick_folder(title: &str) -> Option<PathBuf> {
    rfd::FileDialog::new().set_title(title).pick_folder()
}

pub fn pick_bundle_file() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title("Select CryptBox Profile Bundle")
        .add_filter("CryptBox Bundle", &["cryptbox"])
        .add_filter("All Files", &["*"])
        .pick_file()
}

pub fn save_bundle_file(default_name: &str) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title("Export CryptBox Profile Bundle")
        .set_file_name(default_name)
        .add_filter("CryptBox Bundle", &["cryptbox"])
        .save_file()
}

pub fn save_recovery_file(default_name: &str) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title("Save CryptBox Recovery Kit")
        .set_file_name(default_name)
        .add_filter("Text File", &["txt"])
        .save_file()
}

pub fn pick_any_file(title: &str) -> Option<PathBuf> {
    rfd::FileDialog::new().set_title(title).pick_file()
}

pub fn pick_share_file() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title("Select Encrypted .cbshare File")
        .add_filter("CryptBox Share", &["cbshare"])
        .add_filter("All Files", &["*"])
        .pick_file()
}

pub fn save_share_file(default_name: &str) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title("Save Encrypted .cbshare File")
        .set_file_name(default_name)
        .add_filter("CryptBox Share", &["cbshare"])
        .save_file()
}

pub fn save_web_share_file(default_name: &str) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title("Save Zero-Knowledge Web Share HTML")
        .set_file_name(default_name)
        .add_filter("Web Share HTML", &["html"])
        .save_file()
}

pub fn pick_multiple_files(title: &str) -> Vec<PathBuf> {
    rfd::FileDialog::new()
        .set_title(title)
        .pick_files()
        .unwrap_or_default()
}
