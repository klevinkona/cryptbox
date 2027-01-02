use anyhow::Result;
use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

pub const DEFAULT_PHOTOS_SUBDIR: &str = "Photos";
pub const LEGACY_CAMERA_SUBDIR: &str = "Camera Uploads";
pub const PHOTOS_META_FILE: &str = ".cryptbox_photos_meta.json";
pub const PHOTOS_INDEX_FILE: &str = ".cryptbox_photos_index.json";
const MAX_EXIF_READ_BYTES: u64 = 256 * 1024;
const MAX_IFD_ENTRIES: usize = 96;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ExifInfo {
    pub taken_at: Option<DateTime<Utc>>,
    pub camera: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub gps_lat: Option<f64>,
    pub gps_lon: Option<f64>,
    pub location: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhotoItem {
    pub rel_path: String,
    pub filename: String,
    pub size_bytes: u64,
    pub is_video: bool,
    pub taken_at: DateTime<Utc>,
    pub source_album: String,
    pub favorite: bool,
    #[serde(default)]
    pub camera: Option<String>,
    #[serde(default)]
    pub width: Option<u32>,
    #[serde(default)]
    pub height: Option<u32>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub mtime_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhotoIndexEntry {
    pub size_bytes: u64,
    pub mtime_unix: i64,
    pub exif: ExifInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PhotoIndexStore {
    #[serde(default)]
    pub entries: BTreeMap<String, PhotoIndexEntry>,
}

impl PhotoIndexStore {
    pub fn load(sync_dir: &Path) -> Self {
        let p = sync_dir.join(PHOTOS_INDEX_FILE);
        fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, sync_dir: &Path) -> Result<()> {
        let p = sync_dir.join(PHOTOS_INDEX_FILE);
        let tmp = sync_dir.join(".tmp_photos_index.json");
        let json = serde_json::to_string_pretty(self)?;
        fs::write(&tmp, json)?;
        fs::rename(&tmp, &p)?;
        Ok(())
    }
}

const MAJOR_CITIES: &[(f64, f64, &str)] = &[
    (41.3275, 19.8187, "Tirana, AL"),
    (42.6629, 21.1655, "Pristina, XK"),
    (41.9981, 21.4254, "Skopje, MK"),
    (41.3275, 19.4469, "Durres, AL"),
    (40.4667, 19.4897, "Vlore, AL"),
    (42.0693, 19.5033, "Shkoder, AL"),
    (42.4304, 19.2594, "Podgorica, ME"),
    (44.7866, 20.4489, "Belgrade, RS"),
    (43.8563, 18.4131, "Sarajevo, BA"),
    (45.8150, 15.9819, "Zagreb, HR"),
    (46.0569, 14.5058, "Ljubljana, SI"),
    (42.6977, 23.3219, "Sofia, BG"),
    (44.4268, 26.1025, "Bucharest, RO"),
    (37.9838, 23.7275, "Athens, GR"),
    (40.6401, 22.9444, "Thessaloniki, GR"),
    (41.9028, 12.4964, "Rome, IT"),
    (45.4642, 9.1900, "Milan, IT"),
    (40.8518, 14.2681, "Naples, IT"),
    (45.4408, 12.3155, "Venice, IT"),
    (43.7696, 11.2558, "Florence, IT"),
    (48.2082, 16.3738, "Vienna, AT"),
    (47.3769, 8.5417, "Zurich, CH"),
    (46.2044, 6.1432, "Geneva, CH"),
    (48.1351, 11.5820, "Munich, DE"),
    (52.5200, 13.4050, "Berlin, DE"),
    (50.1109, 8.6821, "Frankfurt, DE"),
    (53.5511, 9.9937, "Hamburg, DE"),
    (48.8566, 2.3522, "Paris, FR"),
    (45.7640, 4.8357, "Lyon, FR"),
    (43.2965, 5.3698, "Marseille, FR"),
    (51.5074, -0.1278, "London, GB"),
    (53.4808, -2.2426, "Manchester, GB"),
    (55.9533, -3.1883, "Edinburgh, GB"),
    (53.3498, -6.2603, "Dublin, IE"),
    (52.3676, 4.9041, "Amsterdam, NL"),
    (50.8503, 4.3517, "Brussels, BE"),
    (40.4168, -3.7038, "Madrid, ES"),
    (41.3874, 2.1686, "Barcelona, ES"),
    (38.7223, -9.1393, "Lisbon, PT"),
    (55.6761, 12.5683, "Copenhagen, DK"),
    (59.3293, 18.0686, "Stockholm, SE"),
    (59.9139, 10.7522, "Oslo, NO"),
    (60.1699, 24.9384, "Helsinki, FI"),
    (64.1466, -21.9426, "Reykjavik, IS"),
    (52.2297, 21.0122, "Warsaw, PL"),
    (50.0755, 14.4378, "Prague, CZ"),
    (47.4979, 19.0402, "Budapest, HU"),
    (41.0082, 28.9784, "Istanbul, TR"),
    (39.9334, 32.8597, "Ankara, TR"),
    (25.2048, 55.2708, "Dubai, AE"),
    (24.4539, 54.3773, "Abu Dhabi, AE"),
    (30.0444, 31.2357, "Cairo, EG"),
    (33.5731, -7.5898, "Casablanca, MA"),
    (32.0853, 34.7818, "Tel Aviv, IL"),
    (40.7128, -74.0060, "New York, US"),
    (42.3601, -71.0589, "Boston, US"),
    (38.9072, -77.0369, "Washington, US"),
    (25.7617, -80.1918, "Miami, US"),
    (41.8781, -87.6298, "Chicago, US"),
    (32.7767, -96.7970, "Dallas, US"),
    (39.7392, -104.9903, "Denver, US"),
    (47.6062, -122.3321, "Seattle, US"),
    (37.7749, -122.4194, "San Francisco, US"),
    (34.0522, -118.2437, "Los Angeles, US"),
    (43.6532, -79.3832, "Toronto, CA"),
    (49.2827, -123.1207, "Vancouver, CA"),
    (19.4326, -99.1332, "Mexico City, MX"),
    (-23.5505, -46.6333, "Sao Paulo, BR"),
    (-34.6037, -58.3816, "Buenos Aires, AR"),
    (35.6762, 139.6503, "Tokyo, JP"),
    (34.6937, 135.5023, "Osaka, JP"),
    (37.5665, 126.9780, "Seoul, KR"),
    (1.3521, 103.8198, "Singapore, SG"),
    (22.3193, 114.1694, "Hong Kong, HK"),
    (13.7563, 100.5018, "Bangkok, TH"),
    (28.6139, 77.2090, "New Delhi, IN"),
    (-33.8688, 151.2093, "Sydney, AU"),
    (-37.8136, 144.9631, "Melbourne, AU"),
];

fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let r = 6371.0_f64;
    let dlat = (lat2 - lat1).to_radians();
    let dlon = (lon2 - lon1).to_radians();
    let a = (dlat / 2.0).sin().powi(2)
        + lat1.to_radians().cos() * lat2.to_radians().cos() * (dlon / 2.0).sin().powi(2);
    let c = 2.0 * a.sqrt().asin();
    r * c
}

/// 100% offline city-level reverse geocode using a built-in table of major cities.
/// Falls back to compact rounded coordinates when farther than 85 km from a listed city.
pub fn offline_reverse_geocode(lat: f64, lon: f64) -> String {
    let mut best: Option<(f64, &str)> = None;
    for &(clat, clon, name) in MAJOR_CITIES {
        let d = haversine_km(lat, lon, clat, clon);
        if best.is_none_or(|(bd, _)| d < bd) {
            best = Some((d, name));
        }
    }
    if let Some((dist, name)) = best
        && dist <= 85.0
    {
        return name.to_string();
    }
    let ns = if lat >= 0.0 { 'N' } else { 'S' };
    let ew = if lon >= 0.0 { 'E' } else { 'W' };
    format!("{:.2}°{ns}, {:.2}°{ew}", lat.abs(), lon.abs())
}

fn read_u16(buf: &[u8], off: usize, le: bool) -> Option<u16> {
    let b = buf.get(off..off.checked_add(2)?)?;
    Some(if le {
        u16::from_le_bytes([b[0], b[1]])
    } else {
        u16::from_be_bytes([b[0], b[1]])
    })
}

fn read_u32(buf: &[u8], off: usize, le: bool) -> Option<u32> {
    let b = buf.get(off..off.checked_add(4)?)?;
    Some(if le {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    })
}

fn read_u16_be(buf: &[u8], off: usize) -> Option<u16> {
    read_u16(buf, off, false)
}

fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    read_u32(buf, off, false)
}

fn read_tiff_ascii(tiff: &[u8], entry_off: usize, count: usize, le: bool) -> Option<String> {
    if count == 0 || count > 256 {
        return None;
    }
    let raw = if count <= 4 {
        tiff.get(entry_off + 8..entry_off + 8 + count)?
    } else {
        let val_off = read_u32(tiff, entry_off + 8, le)? as usize;
        tiff.get(val_off..val_off.checked_add(count)?)?
    };
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let s = String::from_utf8_lossy(&raw[..end]).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn read_tiff_int(tiff: &[u8], entry_off: usize, typ: u16, count: usize, le: bool) -> Option<u32> {
    if count < 1 {
        return None;
    }
    match typ {
        3 => read_u16(tiff, entry_off + 8, le).map(u32::from), // SHORT
        4 => read_u32(tiff, entry_off + 8, le),                // LONG
        _ => None,
    }
}

fn read_tiff_gps_coord(tiff: &[u8], entry_off: usize, typ: u16, count: usize, le: bool) -> Option<f64> {
    if typ != 5 || count < 3 {
        return None;
    }
    let val_off = read_u32(tiff, entry_off + 8, le)? as usize;
    let mut parts = [0.0_f64; 3];
    for (i, slot) in parts.iter_mut().enumerate() {
        let r_off = val_off.checked_add(i.checked_mul(8)?)?;
        let num = read_u32(tiff, r_off, le)? as f64;
        let den = read_u32(tiff, r_off.checked_add(4)?, le)? as f64;
        if den == 0.0 || !num.is_finite() || !den.is_finite() {
            return None;
        }
        *slot = num / den;
    }
    let deg = parts[0] + parts[1] / 60.0 + parts[2] / 3600.0;
    if deg.is_finite() && (0.0..=180.0).contains(&deg) {
        Some(deg)
    } else {
        None
    }
}

fn parse_exif_datetime(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    NaiveDateTime::parse_from_str(trimmed, "%Y:%m:%d %H:%M:%S")
        .or_else(|_| NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S"))
        .ok()
        .map(|ndt| Utc.from_utc_datetime(&ndt))
}

fn combine_camera_name(make: Option<String>, model: Option<String>) -> Option<String> {
    match (make, model) {
        (Some(mk), Some(md)) => {
            let mk_t = mk.trim();
            let md_t = md.trim();
            if md_t.to_ascii_lowercase().starts_with(&mk_t.to_ascii_lowercase()) {
                Some(md_t.to_string())
            } else {
                Some(format!("{mk_t} {md_t}"))
            }
        }
        (None, Some(md)) => Some(md.trim().to_string()),
        (Some(mk), None) => Some(mk.trim().to_string()),
        (None, None) => None,
    }
}

fn parse_tiff_exif(tiff: &[u8]) -> ExifInfo {
    let mut info = ExifInfo::default();
    let Some(order) = tiff.get(0..4) else {
        return info;
    };
    let le = match order {
        b"II\x2a\x00" => true,
        b"MM\x00\x2a" => false,
        _ => return info,
    };
    let Some(ifd0_off) = read_u32(tiff, 4, le).map(|v| v as usize) else {
        return info;
    };
    let Some(ifd0_count) = read_u16(tiff, ifd0_off, le).map(|v| (v as usize).min(MAX_IFD_ENTRIES))
    else {
        return info;
    };

    let mut make: Option<String> = None;
    let mut model: Option<String> = None;
    let mut dt_ifd0: Option<DateTime<Utc>> = None;
    let mut dt_orig: Option<DateTime<Utc>> = None;
    let mut dt_digit: Option<DateTime<Utc>> = None;
    let mut exif_ifd_off: Option<usize> = None;
    let mut gps_ifd_off: Option<usize> = None;

    for i in 0..ifd0_count {
        let Some(e_off) = ifd0_off.checked_add(2).and_then(|b| b.checked_add(i * 12)) else {
            break;
        };
        let (Some(tag), Some(typ), Some(cnt)) = (
            read_u16(tiff, e_off, le),
            read_u16(tiff, e_off + 2, le),
            read_u32(tiff, e_off + 4, le).map(|v| v as usize),
        ) else {
            break;
        };
        match tag {
            0x0100 => info.width = read_tiff_int(tiff, e_off, typ, cnt, le).or(info.width),
            0x0101 => info.height = read_tiff_int(tiff, e_off, typ, cnt, le).or(info.height),
            0x010F => make = read_tiff_ascii(tiff, e_off, cnt, le).or(make),
            0x0110 => model = read_tiff_ascii(tiff, e_off, cnt, le).or(model),
            0x0132 => {
                if let Some(s) = read_tiff_ascii(tiff, e_off, cnt, le) {
                    dt_ifd0 = parse_exif_datetime(&s);
                }
            }
            0x8769 => exif_ifd_off = read_u32(tiff, e_off + 8, le).map(|v| v as usize),
            0x8825 => gps_ifd_off = read_u32(tiff, e_off + 8, le).map(|v| v as usize),
            _ => {}
        }
    }

    if let Some(ex_off) = exif_ifd_off
        && let Some(cnt_entries) =
            read_u16(tiff, ex_off, le).map(|v| (v as usize).min(MAX_IFD_ENTRIES))
    {
        for i in 0..cnt_entries {
            let Some(e_off) = ex_off.checked_add(2).and_then(|b| b.checked_add(i * 12)) else {
                break;
            };
            let (Some(tag), Some(typ), Some(cnt)) = (
                read_u16(tiff, e_off, le),
                read_u16(tiff, e_off + 2, le),
                read_u32(tiff, e_off + 4, le).map(|v| v as usize),
            ) else {
                break;
            };
            match tag {
                0x9003 => {
                    if let Some(s) = read_tiff_ascii(tiff, e_off, cnt, le) {
                        dt_orig = parse_exif_datetime(&s);
                    }
                }
                0x9004 => {
                    if let Some(s) = read_tiff_ascii(tiff, e_off, cnt, le) {
                        dt_digit = parse_exif_datetime(&s);
                    }
                }
                0xA002 => {
                    if let Some(w) = read_tiff_int(tiff, e_off, typ, cnt, le) {
                        info.width = Some(w);
                    }
                }
                0xA003 => {
                    if let Some(h) = read_tiff_int(tiff, e_off, typ, cnt, le) {
                        info.height = Some(h);
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(g_off) = gps_ifd_off
        && let Some(cnt_entries) =
            read_u16(tiff, g_off, le).map(|v| (v as usize).min(MAX_IFD_ENTRIES))
    {
        let mut lat_ref: Option<String> = None;
        let mut lon_ref: Option<String> = None;
        let mut lat_val: Option<f64> = None;
        let mut lon_val: Option<f64> = None;

        for i in 0..cnt_entries {
            let Some(e_off) = g_off.checked_add(2).and_then(|b| b.checked_add(i * 12)) else {
                break;
            };
            let (Some(tag), Some(typ), Some(cnt)) = (
                read_u16(tiff, e_off, le),
                read_u16(tiff, e_off + 2, le),
                read_u32(tiff, e_off + 4, le).map(|v| v as usize),
            ) else {
                break;
            };
            match tag {
                0x0001 => lat_ref = read_tiff_ascii(tiff, e_off, cnt, le),
                0x0002 => lat_val = read_tiff_gps_coord(tiff, e_off, typ, cnt, le),
                0x0003 => lon_ref = read_tiff_ascii(tiff, e_off, cnt, le),
                0x0004 => lon_val = read_tiff_gps_coord(tiff, e_off, typ, cnt, le),
                _ => {}
            }
        }

        if let (Some(mut lat), Some(mut lon)) = (lat_val, lon_val) {
            if lat_ref
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case("S"))
            {
                lat = -lat;
            }
            if lon_ref
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case("W"))
            {
                lon = -lon;
            }
            if lat.is_finite()
                && lon.is_finite()
                && (-90.0..=90.0).contains(&lat)
                && (-180.0..=180.0).contains(&lon)
                && (lat.abs() > 0.0001 || lon.abs() > 0.0001)
            {
                info.gps_lat = Some(lat);
                info.gps_lon = Some(lon);
                info.location = Some(offline_reverse_geocode(lat, lon));
            }
        }
    }

    info.camera = combine_camera_name(make, model);
    info.taken_at = dt_orig.or(dt_digit).or(dt_ifd0);
    info
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Pure-Rust, bounds-checked EXIF parser supporting JPEG (`APP1`/`SOF`), PNG (`eXIf`/`IHDR`),
/// raw TIFF, and ISO-BMFF/HEIC embedded `Exif\0\0` streams. Never panics on malformed bytes.
pub fn parse_exif_from_bytes(data: &[u8]) -> ExifInfo {
    // 1. JPEG
    if data.starts_with(&[0xFF, 0xD8]) {
        let mut info = ExifInfo::default();
        let mut pos = 2usize;
        let mut fallback_w = None;
        let mut fallback_h = None;
        while pos + 4 <= data.len() {
            if data.get(pos) != Some(&0xFF) {
                pos += 1;
                continue;
            }
            while data.get(pos) == Some(&0xFF) {
                pos += 1;
            }
            let Some(&marker) = data.get(pos) else {
                break;
            };
            pos += 1;
            if marker == 0xD9 || marker == 0xDA {
                // EOI or SOS (image scan data starts)
                break;
            }
            if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
                continue;
            }
            let Some(seg_len) = read_u16_be(data, pos).map(|l| l as usize) else {
                break;
            };
            if seg_len < 2 {
                break;
            }
            let body_start = pos + 2;
            let Some(body_end) = pos.checked_add(seg_len) else {
                break;
            };
            let Some(body) = data.get(body_start..body_end) else {
                break;
            };
            if marker == 0xE1 && body.starts_with(b"Exif\0\0") && body.len() > 6 {
                let parsed = parse_tiff_exif(&body[6..]);
                if parsed.taken_at.is_some() {
                    info.taken_at = parsed.taken_at;
                }
                if parsed.camera.is_some() {
                    info.camera = parsed.camera;
                }
                if parsed.width.is_some() {
                    info.width = parsed.width;
                }
                if parsed.height.is_some() {
                    info.height = parsed.height;
                }
                if parsed.gps_lat.is_some() {
                    info.gps_lat = parsed.gps_lat;
                    info.gps_lon = parsed.gps_lon;
                    info.location = parsed.location;
                }
            } else if matches!(marker, 0xC0..=0xC2) && body.len() >= 5 {
                fallback_h = read_u16_be(body, 1).map(u32::from);
                fallback_w = read_u16_be(body, 3).map(u32::from);
            }
            pos = body_end;
        }
        if info.width.is_none() {
            info.width = fallback_w;
        }
        if info.height.is_none() {
            info.height = fallback_h;
        }
        return info;
    }

    // 2. PNG
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        let mut info = ExifInfo::default();
        let mut fallback_w = None;
        let mut fallback_h = None;
        let mut pos = 8usize;
        while pos + 12 <= data.len() {
            let Some(chunk_len) = read_u32_be(data, pos).map(|l| l as usize) else {
                break;
            };
            let Some(chunk_type) = data.get(pos + 4..pos + 8) else {
                break;
            };
            let body_start = pos + 8;
            let Some(body_end) = body_start.checked_add(chunk_len) else {
                break;
            };
            let Some(body) = data.get(body_start..body_end) else {
                break;
            };
            if chunk_type == b"IHDR" && body.len() >= 8 {
                fallback_w = read_u32_be(body, 0);
                fallback_h = read_u32_be(body, 4);
            } else if chunk_type == b"eXIf" {
                let parsed = parse_tiff_exif(body);
                info = parsed;
            } else if chunk_type == b"IEND" {
                break;
            }
            pos = match body_end.checked_add(4) {
                Some(next) => next,
                None => break,
            };
        }
        if info.width.is_none() {
            info.width = fallback_w;
        }
        if info.height.is_none() {
            info.height = fallback_h;
        }
        return info;
    }

    // 3. Raw TIFF
    if data.starts_with(b"II\x2a\x00") || data.starts_with(b"MM\x00\x2a") {
        return parse_tiff_exif(data);
    }

    // 4. HEIC / ISO-BMFF fallback: scan bounded prefix for `Exif\0\0` + TIFF header
    let bounded = &data[..data.len().min(MAX_EXIF_READ_BYTES as usize)];
    if let Some(off) = find_subslice(bounded, b"Exif\0\0II\x2a\x00")
        .or_else(|| find_subslice(bounded, b"Exif\0\0MM\x00\x2a"))
    {
        return parse_tiff_exif(&bounded[off + 6..]);
    }

    ExifInfo::default()
}

fn read_exif_from_file(path: &Path) -> ExifInfo {
    let Ok(file) = File::open(path) else {
        return ExifInfo::default();
    };
    let mut buf = Vec::new();
    if file.take(MAX_EXIF_READ_BYTES).read_to_end(&mut buf).is_err() {
        return ExifInfo::default();
    }
    parse_exif_from_bytes(&buf)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PhotoMetadataStore {
    #[serde(default)]
    pub favorites: BTreeSet<String>,
    #[serde(default)]
    pub albums: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone)]
pub struct MemoryGroup {
    pub years_ago: i32,
    pub title: String,
    pub items: Vec<PhotoItem>,
}

#[derive(Debug, Clone)]
pub struct MonthGroup {
    pub key: String,
    pub label: String,
    pub items: Vec<PhotoItem>,
}

impl PhotoMetadataStore {
    pub fn load(sync_dir: &Path) -> Self {
        let p = sync_dir.join(PHOTOS_META_FILE);
        fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, sync_dir: &Path) -> Result<()> {
        let p = sync_dir.join(PHOTOS_META_FILE);
        let json = serde_json::to_string_pretty(self)?;
        fs::write(&p, json)?;
        Ok(())
    }

    pub fn toggle_favorite(sync_dir: &Path, rel_path: &str) -> Result<bool> {
        let mut store = Self::load(sync_dir);
        let now_fav = if store.favorites.contains(rel_path) {
            store.favorites.remove(rel_path);
            false
        } else {
            store.favorites.insert(rel_path.to_string());
            true
        };
        store.save(sync_dir)?;
        Ok(now_fav)
    }
}

pub fn classify_media_extension(path: &Path) -> Option<bool> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" | "png" | "webp" | "heic" | "heif" | "gif" | "bmp" => Some(false),
        "mp4" | "mov" | "mkv" | "webm" | "3gp" | "avi" => Some(true),
        _ => None,
    }
}

/// Extracts capture date from common camera filenames (`IMG_20251227_...`, `PXL_20241227_...`,
/// `2023-12-27_...`) or `YYYY/MM` folder segments, falling back to file modification time.
pub fn infer_taken_at(rel_path: &str, filename: &str, fallback: DateTime<Utc>) -> DateTime<Utc> {
    // 1. Try 8-digit YYYYMMDD inside filename (e.g. IMG_20251227_140512.jpg)
    let bytes = filename.as_bytes();
    for i in 0..bytes.len().saturating_sub(7) {
        if bytes[i..i + 8].iter().all(|b| b.is_ascii_digit())
            && let Ok(y) = filename[i..i + 4].parse::<i32>()
            && (1990..=2100).contains(&y)
            && let Ok(m) = filename[i + 4..i + 6].parse::<u32>()
            && let Ok(d) = filename[i + 6..i + 8].parse::<u32>()
            && let Some(nd) = NaiveDate::from_ymd_opt(y, m, d)
            && let Some(ndt) = nd.and_hms_opt(12, 0, 0)
        {
            return Utc.from_utc_datetime(&ndt);
        }
    }

    // 2. Try YYYY-MM-DD inside filename
    for i in 0..bytes.len().saturating_sub(9) {
        if bytes[i + 4] == b'-'
            && bytes[i + 7] == b'-'
            && bytes[i..i + 4].iter().all(|b| b.is_ascii_digit())
            && bytes[i + 5..i + 7].iter().all(|b| b.is_ascii_digit())
            && bytes[i + 8..i + 10].iter().all(|b| b.is_ascii_digit())
            && let Ok(y) = filename[i..i + 4].parse::<i32>()
            && (1990..=2100).contains(&y)
            && let Ok(m) = filename[i + 5..i + 7].parse::<u32>()
            && let Ok(d) = filename[i + 8..i + 10].parse::<u32>()
            && let Some(nd) = NaiveDate::from_ymd_opt(y, m, d)
            && let Some(ndt) = nd.and_hms_opt(12, 0, 0)
        {
            return Utc.from_utc_datetime(&ndt);
        }
    }

    // 3. Try folder YYYY/MM or YYYY-MM
    let parts: Vec<&str> = rel_path.split('/').collect();
    for win in parts.windows(2) {
        if win[0].len() == 4
            && win[1].len() == 2
            && let (Ok(y), Ok(m)) = (win[0].parse::<i32>(), win[1].parse::<u32>())
            && (1990..=2100).contains(&y)
            && (1..=12).contains(&m)
            && let Some(nd) = NaiveDate::from_ymd_opt(y, m, 15)
            && let Some(ndt) = nd.and_hms_opt(12, 0, 0)
        {
            return Utc.from_utc_datetime(&ndt);
        }
    }

    fallback
}

fn infer_source_album(rel_path: &str) -> String {
    let lower = rel_path.to_ascii_lowercase();
    if lower.contains("/whatsapp/") || lower.starts_with("photos/whatsapp/") {
        "WhatsApp".to_string()
    } else if lower.contains("/screenshots/") || lower.starts_with("photos/screenshots/") {
        "Screenshots".to_string()
    } else if lower.contains("/camera/")
        || lower.starts_with("camera uploads/")
        || lower.starts_with("photos/camera/")
    {
        "Camera".to_string()
    } else {
        "Photos".to_string()
    }
}

struct ScanCtx<'a> {
    sync_dir: &'a Path,
    meta: &'a PhotoMetadataStore,
    index: PhotoIndexStore,
    index_dirty: bool,
    seen_paths: BTreeSet<String>,
    items: Vec<PhotoItem>,
    cap: usize,
}

fn walk_photos_dir(ctx: &mut ScanCtx<'_>, dir: &Path) {
    if ctx.items.len() >= ctx.cap {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        if ctx.items.len() >= ctx.cap {
            break;
        }
        let p = entry.path();
        if p.is_dir() {
            if p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with('.'))
            {
                continue;
            }
            walk_photos_dir(ctx, &p);
        } else if p.is_file()
            && let Some(is_video) = classify_media_extension(&p)
        {
            let Ok(rel) = p.strip_prefix(ctx.sync_dir) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if !ctx.seen_paths.insert(rel_str.clone()) {
                continue;
            }
            let filename = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("media")
                .to_string();
            let (size_bytes, mtime) = fs::metadata(&p)
                .map(|m| {
                    let dt = m
                        .modified()
                        .ok()
                        .map(DateTime::<Utc>::from)
                        .unwrap_or_else(Utc::now);
                    (m.len(), dt)
                })
                .unwrap_or((0, Utc::now()));
            let mtime_unix = mtime.timestamp();
            let exif = if is_video {
                ExifInfo::default()
            } else if let Some(cached) = ctx.index.entries.get(&rel_str)
                && cached.size_bytes == size_bytes
                && cached.mtime_unix == mtime_unix
            {
                cached.exif.clone()
            } else {
                let parsed = read_exif_from_file(&p);
                ctx.index.entries.insert(
                    rel_str.clone(),
                    PhotoIndexEntry {
                        size_bytes,
                        mtime_unix,
                        exif: parsed.clone(),
                    },
                );
                ctx.index_dirty = true;
                parsed
            };
            let taken_at = exif
                .taken_at
                .unwrap_or_else(|| infer_taken_at(&rel_str, &filename, mtime));
            let source_album = infer_source_album(&rel_str);
            let favorite = ctx.meta.favorites.contains(&rel_str);
            ctx.items.push(PhotoItem {
                rel_path: rel_str,
                filename,
                size_bytes,
                is_video,
                taken_at,
                source_album,
                favorite,
                camera: exif.camera,
                width: exif.width,
                height: exif.height,
                location: exif.location,
                mtime_unix,
            });
        }
    }
}

/// Scans `<sync_dir>/Photos` (and legacy `<sync_dir>/Camera Uploads`) for all encrypted photos
/// and videos, maintaining the local `.cryptbox_photos_index.json` EXIF cache, sorted newest-first.
pub fn scan_vault_photos(sync_dir: &Path) -> Vec<PhotoItem> {
    let meta = PhotoMetadataStore::load(sync_dir);
    let mut ctx = ScanCtx {
        sync_dir,
        meta: &meta,
        index: PhotoIndexStore::load(sync_dir),
        index_dirty: false,
        seen_paths: BTreeSet::new(),
        items: Vec::new(),
        cap: 2500,
    };
    let roots: [PathBuf; 5] = [
        sync_dir.join(DEFAULT_PHOTOS_SUBDIR),
        sync_dir.join("Photo"),
        sync_dir.join(LEGACY_CAMERA_SUBDIR),
        sync_dir.join("Video"),
        sync_dir.join("Videos"),
    ];
    for root in &roots {
        if root.is_dir() {
            walk_photos_dir(&mut ctx, root);
        }
    }
    if sync_dir.is_dir() {
        walk_photos_dir(&mut ctx, sync_dir);
    }
    let before = ctx.index.entries.len();
    ctx.index.entries.retain(|k, _| ctx.seen_paths.contains(k));
    if ctx.index.entries.len() != before {
        ctx.index_dirty = true;
    }
    if ctx.index_dirty {
        let _ = ctx.index.save(sync_dir);
    }
    ctx.items
        .sort_by(|a, b| b.taken_at.cmp(&a.taken_at).then_with(|| a.filename.cmp(&b.filename)));
    ctx.items
}

/// Computes 100% local "On This Day" Memories using the current UTC date.
pub fn build_memories_now(items: &[PhotoItem]) -> Vec<MemoryGroup> {
    build_memories(items, Utc::now())
}

/// Incrementally copies new photos/videos from a configured `rclone` Google Photos remote
/// into `<sync_dir>/Photos/Google Photos` (throttled to once every 30 min unless `force = true`).
pub fn sync_google_photos_import(
    paths: &crate::config::AppPaths,
    config: &crate::config::AppConfig,
    force: bool,
) -> Result<bool> {
    let remote = config.gphotos_auto_import_remote.trim();
    if remote.is_empty() {
        return Ok(false);
    }
    let stamp = paths.data_dir.join("gphotos_last_import");
    if !force
        && let Ok(meta) = fs::metadata(&stamp)
        && let Ok(modified) = meta.modified()
        && let Ok(age) = modified.elapsed()
        && age < std::time::Duration::from_secs(1800)
    {
        return Ok(false);
    }
    let Some(sys_conf) = crate::rclone::system_rclone_config_path() else {
        return Ok(false);
    };
    let dest = config.sync_dir.join(DEFAULT_PHOTOS_SUBDIR).join("Google Photos");
    fs::create_dir_all(&dest)?;
    let src = if remote.contains(':') {
        remote.to_string()
    } else {
        format!("{remote}:media/by-month")
    };
    let out = crate::rclone::rclone_command(Some(paths))
        .args(["copy", "--ignore-existing", "--ask-password=false", "--config"])
        .arg(&sys_conf)
        .arg(&src)
        .arg(&dest)
        .output()
        .map_err(|e| anyhow::anyhow!("failed to run rclone for Google Photos import: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        crate::sync::append_log(paths, &format!("Google Photos import failed: {err}"));
        anyhow::bail!("Google Photos import failed: {err}");
    }
    let _ = fs::write(&stamp, Utc::now().to_rfc3339());
    crate::sync::append_log(
        paths,
        &format!("Imported new media from Google Photos ('{remote}') into Photos/Google Photos"),
    );
    Ok(true)
}

/// Computes 100% local "On This Day" Memories (photos taken in previous years within ±3 days
/// of `today`'s month & day), grouped by how many years ago.
pub fn build_memories(items: &[PhotoItem], today: DateTime<Utc>) -> Vec<MemoryGroup> {
    let today_y = today.year();
    let today_ord = today.ordinal() as i32;
    let mut by_years: BTreeMap<i32, Vec<PhotoItem>> = BTreeMap::new();

    for item in items {
        let yrs = today_y - item.taken_at.year();
        if yrs < 1 {
            continue;
        }
        let item_ord = item.taken_at.ordinal() as i32;
        let diff = (today_ord - item_ord).abs();
        let wrapped_diff = diff.min(365 - diff);
        if wrapped_diff <= 3 {
            by_years.entry(yrs).or_default().push(item.clone());
        }
    }

    by_years
        .into_iter()
        .map(|(years_ago, group_items)| {
            let title = if years_ago == 1 {
                format!("1 Year Ago • {}", today.format("%b %d"))
            } else {
                format!("{years_ago} Years Ago • {}", today.format("%b %d"))
            };
            MemoryGroup {
                years_ago,
                title,
                items: group_items,
            }
        })
        .collect()
}

/// Groups photos by `YYYY-MM` with human-readable month headings (`December 2026`).
pub fn group_by_month(items: &[PhotoItem]) -> Vec<MonthGroup> {
    let mut groups: Vec<MonthGroup> = Vec::new();
    for item in items {
        let key = item.taken_at.format("%Y-%m").to_string();
        let label = item.taken_at.format("%B %Y").to_string();
        if let Some(last) = groups.last_mut()
            && last.key == key
        {
            last.items.push(item.clone());
        } else {
            groups.push(MonthGroup {
                key,
                label,
                items: vec![item.clone()],
            });
        }
    }
    groups
}

/// Zero-knowledge local search across filename, year, month name, source album,
/// EXIF camera make/model, offline city/GPS location, and image dimensions.
pub fn filter_photos(
    items: &[PhotoItem],
    query: &str,
    only_favorites: bool,
    only_videos: bool,
) -> Vec<PhotoItem> {
    let q = query.trim().to_ascii_lowercase();
    items
        .iter()
        .filter(|it| {
            if only_favorites && !it.favorite {
                return false;
            }
            if only_videos && !it.is_video {
                return false;
            }
            if q.is_empty() {
                return true;
            }
            let dim_str = match (it.width, it.height) {
                (Some(w), Some(h)) => {
                    if w >= 3840 || h >= 2160 {
                        format!("{w}x{h} 4k")
                    } else {
                        format!("{w}x{h}")
                    }
                }
                _ => String::new(),
            };
            let hay = format!(
                "{} {} {} {} {} {} {}",
                it.filename.to_ascii_lowercase(),
                it.source_album.to_ascii_lowercase(),
                it.taken_at.format("%Y %B %b %Y-%m").to_string().to_ascii_lowercase(),
                it.rel_path.to_ascii_lowercase(),
                it.camera.as_deref().unwrap_or("").to_ascii_lowercase(),
                it.location.as_deref().unwrap_or("").to_ascii_lowercase(),
                dim_str
            );
            q.split_whitespace().all(|tok| hay.contains(tok))
        })
        .cloned()
        .collect()
}
