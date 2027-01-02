use crate::rclone;
use chrono::{DateTime, Utc};
use eframe::egui;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Instant;

#[derive(Clone)]
pub(super) struct CachedLocalEntry {
    pub(super) name: String,
    pub(super) rel_path: String,
    pub(super) abs_path: PathBuf,
    pub(super) is_dir: bool,
    pub(super) size_bytes: u64,
    pub(super) mtime: Option<DateTime<Utc>>,
    pub(super) mtime_unix: i64,
}

#[derive(Default)]
pub(super) struct PhotosState {
    pub(super) items: Vec<crate::photos::PhotoItem>,
    pub(super) memories: Vec<crate::photos::MemoryGroup>,
    pub(super) loaded: bool,
    pub(super) search: String,
    pub(super) only_favorites: bool,
    pub(super) only_videos: bool,
}

pub(super) struct FilesState {
    pub(super) rel_dir: String,
    pub(super) grid_mode: bool,
    pub(super) filter: String,
    pub(super) new_folder_open: bool,
    pub(super) new_folder_name: String,
    pub(super) thumb_textures: BTreeMap<String, egui::TextureHandle>,
    pub(super) thumb_pending: BTreeSet<String>,
    pub(super) cloud_dir: Option<String>,
    pub(super) cloud_entries: Vec<rclone::CloudDirEntry>,
    pub(super) cloud_loading: bool,
    pub(super) cloud_error: Option<String>,
    pub(super) cloud_downloading: BTreeSet<String>,
    pub(super) cloud_cache: BTreeMap<String, (i64, Vec<rclone::CloudDirEntry>)>,
    pub(super) cloud_cache_loaded: bool,
    pub(super) cloud_loading_dirs: BTreeSet<String>,
    pub(super) local_cache_dir: Option<PathBuf>,
    pub(super) local_cache_at: Option<Instant>,
    pub(super) local_cache_entries: Vec<CachedLocalEntry>,
    pub(super) raw_browser_account: Option<String>,
    pub(super) raw_browser_rel_dir: String,
    pub(super) raw_browser_entries: Vec<rclone::CloudDirEntry>,
    pub(super) raw_browser_loading: bool,
    pub(super) raw_browser_error: Option<String>,
}

impl Default for FilesState {
    fn default() -> Self {
        Self {
            rel_dir: String::new(),
            grid_mode: true,
            filter: String::new(),
            new_folder_open: false,
            new_folder_name: String::new(),
            thumb_textures: BTreeMap::new(),
            thumb_pending: BTreeSet::new(),
            cloud_dir: None,
            cloud_entries: Vec::new(),
            cloud_loading: false,
            cloud_error: None,
            cloud_downloading: BTreeSet::new(),
            cloud_cache: BTreeMap::new(),
            cloud_cache_loaded: false,
            cloud_loading_dirs: BTreeSet::new(),
            local_cache_dir: None,
            local_cache_at: None,
            local_cache_entries: Vec::new(),
            raw_browser_account: None,
            raw_browser_rel_dir: String::new(),
            raw_browser_entries: Vec::new(),
            raw_browser_loading: false,
            raw_browser_error: None,
        }
    }
}

pub(super) struct SelectiveSyncState {
    pub(super) folders: Vec<String>,
    pub(super) loading: bool,
    pub(super) modal_open: bool,
    pub(super) draft_excluded: BTreeSet<String>,
    pub(super) remove_local: bool,
    pub(super) applying: bool,
}

impl Default for SelectiveSyncState {
    fn default() -> Self {
        Self {
            folders: Vec::new(),
            loading: false,
            modal_open: false,
            draft_excluded: BTreeSet::new(),
            remove_local: true,
            applying: false,
        }
    }
}

#[derive(Default)]
pub(super) struct VersionsState {
    pub(super) search: String,
    pub(super) filter: u8,
    pub(super) confirm_empty_trash: bool,
    pub(super) cloud_versions: Vec<crate::versions::VersionSnapshot>,
    pub(super) cloud_versions_loaded: bool,
    pub(super) rewind_selected_id: String,
    pub(super) confirm_rewind: bool,
}

pub(super) struct LightboxState {
    pub(super) rel_path: Option<String>,
    pub(super) nav_list: Vec<String>,
    pub(super) zoom: f32,
    pub(super) texture: Option<(String, egui::TextureHandle, u32, u32)>,
    pub(super) loading: Option<String>,
}

impl Default for LightboxState {
    fn default() -> Self {
        Self {
            rel_path: None,
            nav_list: Vec::new(),
            zoom: 1.0,
            texture: None,
            loading: None,
        }
    }
}

pub(super) struct ShareState {
    pub(super) src_file: String,
    pub(super) passphrase: String,
    pub(super) recipient_pq_key: String,
    pub(super) expires_hours: u64,
    pub(super) web_share_base_url: String,
    pub(super) web_share_upload_account: String,
    pub(super) last_web_share_url: String,
    pub(super) open_file: String,
    pub(super) open_dir: String,
    pub(super) open_passphrase: String,
}

impl ShareState {
    pub(super) fn new(default_dir: String) -> Self {
        Self {
            src_file: String::new(),
            passphrase: String::new(),
            recipient_pq_key: String::new(),
            expires_hours: 72,
            web_share_base_url: String::new(),
            web_share_upload_account: String::new(),
            last_web_share_url: String::new(),
            open_file: String::new(),
            open_dir: default_dir,
            open_passphrase: String::new(),
        }
    }
}

#[derive(Default)]
pub(super) struct DoctorUiState {
    pub(super) report: Option<crate::doctor::DoctorReport>,
    pub(super) running: bool,
}
