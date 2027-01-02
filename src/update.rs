use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::process::Command;

pub const REPO_RELEASES_API: &str =
    "https://api.github.com/repos/klevinkona/cryptbox/releases/latest";
pub const REPO_RELEASES_PAGE: &str = "https://github.com/klevinkona/cryptbox/releases";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseUpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
}

#[derive(Debug, Deserialize)]
struct GithubLatestRelease {
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

/// Parses a `v1.2.3` or `1.2.3-rc1` version string into `(major, minor, patch)`.
pub fn parse_semver(raw: &str) -> Option<(u32, u32, u32)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next()?.trim();
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts.next()?.parse::<u32>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Returns `true` when `latest` is strictly newer than `current` by semantic version.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

/// Parses a GitHub `/releases/latest` JSON payload and validates the release URL.
pub fn parse_github_release_json(current: &str, json_body: &str) -> Result<ReleaseUpdateInfo> {
    let parsed: GithubLatestRelease =
        serde_json::from_str(json_body).context("invalid GitHub release JSON")?;
    if parsed.draft || parsed.prerelease {
        bail!("ignoring draft or prerelease tag: {}", parsed.tag_name);
    }
    let latest_clean = parsed.tag_name.trim().trim_start_matches(['v', 'V']).to_string();
    if parse_semver(&latest_clean).is_none() {
        bail!("invalid release tag version: {}", parsed.tag_name);
    }
    let release_url = if parsed
        .html_url
        .starts_with("https://github.com/klevinkona/cryptbox/")
    {
        parsed.html_url
    } else {
        REPO_RELEASES_PAGE.to_string()
    };
    let update_available = is_newer_version(current, &latest_clean);
    Ok(ReleaseUpdateInfo {
        current_version: current.trim().trim_start_matches(['v', 'V']).to_string(),
        latest_version: latest_clean,
        update_available,
        release_url,
    })
}

/// Queries GitHub Releases for the latest CryptBox release via `curl`.
pub fn check_latest_github_release() -> Result<ReleaseUpdateInfo> {
    let mut cmd = Command::new("curl");
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = cmd
        .args([
            "-fsSL",
            "--max-time",
            "8",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "User-Agent: CryptBox",
            REPO_RELEASES_API,
        ])
        .output()
        .context("failed to execute curl for update check")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!("update check failed: {err}");
    }
    let body = String::from_utf8_lossy(&out.stdout);
    parse_github_release_json(env!("CARGO_PKG_VERSION"), &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_semver_and_release_json_parsing() {
        assert_eq!(parse_semver("v1.4.0"), Some((1, 4, 0)));
        assert_eq!(parse_semver("1.3.7-beta"), Some((1, 3, 7)));
        assert!(is_newer_version("1.3.7", "v1.4.0"));
        assert!(!is_newer_version("1.4.0", "v1.4.0"));
        assert!(!is_newer_version("1.4.0", "v1.3.7"));

        let newer = r#"{"tag_name":"v1.5.0","html_url":"https://github.com/klevinkona/cryptbox/releases/tag/v1.5.0"}"#;
        let info = parse_github_release_json("1.4.0", newer).unwrap();
        assert!(info.update_available);
        assert_eq!(info.latest_version, "1.5.0");
        assert_eq!(
            info.release_url,
            "https://github.com/klevinkona/cryptbox/releases/tag/v1.5.0"
        );

        let untrusted = r#"{"tag_name":"v1.4.0","html_url":"https://evil.example.com/phish"}"#;
        let info2 = parse_github_release_json("1.4.0", untrusted).unwrap();
        assert!(!info2.update_available);
        assert_eq!(info2.release_url, REPO_RELEASES_PAGE);
    }

    #[test]
    fn test_update_checker_rejects_draft_prerelease_and_malformed_inputs() {
        assert_eq!(parse_semver(""), None);
        assert_eq!(parse_semver("v1.2"), None);
        assert_eq!(parse_semver("1.2.3.4"), None);
        assert_eq!(parse_semver("abc"), None);
        assert_eq!(parse_semver("1.2.x"), None);
        assert_eq!(parse_semver("1.4.0+build.5"), Some((1, 4, 0)));

        let draft = r#"{"tag_name":"v1.5.0","draft":true,"html_url":"https://github.com/klevinkona/cryptbox/releases/tag/v1.5.0"}"#;
        assert!(parse_github_release_json("1.4.0", draft).is_err());

        let pre = r#"{"tag_name":"v1.5.0-rc1","prerelease":true}"#;
        assert!(parse_github_release_json("1.4.0", pre).is_err());

        assert!(parse_github_release_json("1.4.0", "{not-json").is_err());
        assert!(parse_github_release_json("1.4.0", r#"{"tag_name":"not-a-semver"}"#).is_err());

        let missing_url = r#"{"tag_name":"v1.5.0"}"#;
        let info = parse_github_release_json("1.4.0", missing_url).unwrap();
        assert_eq!(info.release_url, REPO_RELEASES_PAGE);

        let wrong_repo = r#"{"tag_name":"v1.5.0","html_url":"https://github.com/other/repo/releases"}"#;
        let info2 = parse_github_release_json("1.4.0", wrong_repo).unwrap();
        assert_eq!(info2.release_url, REPO_RELEASES_PAGE);
    }
}
