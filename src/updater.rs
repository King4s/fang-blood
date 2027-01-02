use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use fang::json::{parse_json, JsonValue};

use crate::verified_kernel::update_kernel;

pub const DEFAULT_FANG_REPO: &str = "King4s/fang";
pub const DEFAULT_BLOOD_REPO: &str = "anomalyco/blood";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateSide {
    Both,
    Fang,
    Blood,
}

impl UpdateSide {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "both" | "all" => Ok(Self::Both),
            "fang" => Ok(Self::Fang),
            "blood" | "upstream" => Ok(Self::Blood),
            other => Err(format!("invalid side '{}' (expected both|fang|blood)", other)),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Both => "both",
            Self::Fang => "fang",
            Self::Blood => "blood",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DualUpdateOptions {
    pub repo_dir: PathBuf,
    pub side: UpdateSide,
    pub apply: bool,
    pub offline: bool,
    pub allow_dirty: bool,
    pub no_install: bool,
    pub force_install: bool,
    pub with_blood_cli: bool,
    pub since_blood: Option<String>,
    pub mark_blood_synced: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BloodReleaseSummary {
    pub tag_name: String,
    pub published_at: String,
    pub html_url: String,
    pub excerpt: String,
}

#[derive(Debug, Clone)]
struct GitRepoState {
    present: bool,
    path: PathBuf,
    branch: String,
    head: String,
    dirty: bool,
    ahead: u64,
    behind: u64,
    fetched: bool,
    error: Option<String>,
}

impl GitRepoState {
    fn missing(path: PathBuf) -> Self {
        Self {
            present: false,
            path,
            branch: String::new(),
            head: String::new(),
            dirty: false,
            ahead: 0,
            behind: 0,
            fetched: false,
            error: Some("repository not found".into()),
        }
    }

    fn to_json(&self, action: &str) -> JsonValue {
        let err = match &self.error {
            Some(e) => JsonValue::Str(e.clone()),
            None => JsonValue::Null,
        };
        JsonValue::obj(vec![
            ("present", JsonValue::Bool(self.present)),
            ("path", JsonValue::Str(self.path.display().to_string())),
            ("branch", JsonValue::Str(self.branch.clone())),
            ("head", JsonValue::Str(self.head.clone())),
            ("dirty", JsonValue::Bool(self.dirty)),
            ("ahead", JsonValue::Int(self.ahead as i64)),
            ("behind", JsonValue::Int(self.behind as i64)),
            ("fetched", JsonValue::Bool(self.fetched)),
            ("action", JsonValue::Str(action.into())),
            ("error", err),
        ])
    }
}

/// Parse a `vX.Y.Z` (or `X.Y.Z-pre`) tag into a numeric 3-tuple.
pub fn parse_semver3(tag: &str) -> Option<(u64, u64, u64)> {
    let trimmed = tag.trim();
    let no_v = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let core = no_v.split(&['-', '+'][..]).next()?;
    let mut parts = core.split('.');
    let maj = parts.next()?.parse::<u64>().ok()?;
    let min = parts.next()?.parse::<u64>().ok()?;
    let pat = parts.next()?.parse::<u64>().ok()?;
    Some((maj, min, pat))
}

fn release_excerpt(body: &str, max_chars: usize) -> String {
    let normalized = body.replace("\r\n", "\n");
    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        return "_No release notes provided._".into();
    }
    let slice = match trimmed.find("## Highlights") {
        Some(idx) => trimmed[idx..].trim(),
        None => trimmed,
    };
    if slice.chars().count() <= max_chars {
        return slice.to_string();
    }
    let mut end_byte = slice.len();
    for (count, (bi, _)) in slice.char_indices().enumerate() {
        if count == max_chars {
            end_byte = bi;
            break;
        }
    }
    let cut = &slice[..end_byte];
    let clean = match cut.rfind('\n') {
        Some(nl) if nl > end_byte / 2 => &cut[..nl],
        _ => cut,
    };
    format!("{}\n...", clean.trim_end())
}

/// Parses GitHub releases JSON, filters non-draft tags strictly newer than `base_tag`
/// using the formally verified `update_kernel`, and returns them sorted ascending.
pub fn parse_blood_releases_json(
    raw: &str,
    base_tag: &str,
    max_scan: usize,
) -> Result<Vec<BloodReleaseSummary>, String> {
    let base_ver = parse_semver3(base_tag)
        .ok_or_else(|| format!("invalid base SemVer tag '{}'", base_tag))?;
    let val = parse_json(raw).map_err(|e| format!("invalid releases JSON: {}", e))?;
    let items = match val {
        JsonValue::Array(arr) => arr,
        _ => return Err("expected JSON array from GitHub releases API".into()),
    };
    let limit = update_kernel::clamp_release_scan(max_scan as u64) as usize;
    let mut newer: Vec<((u64, u64, u64), BloodReleaseSummary)> = Vec::new();
    for item in items.into_iter().take(limit) {
        if item.get("draft").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let tag = match item.get("tag_name").and_then(|v| v.as_str()) {
            Some(t) => t.to_string(),
            None => continue,
        };
        let Some(ver) = parse_semver3(&tag) else {
            continue;
        };
        if !update_kernel::semver_is_newer(
            base_ver.0, base_ver.1, base_ver.2, ver.0, ver.1, ver.2,
        ) {
            continue;
        }
        let published_at = item
            .get("published_at")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let html_url = item
            .get("html_url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let body = item.get("body").and_then(|v| v.as_str()).unwrap_or("");
        newer.push((
            ver,
            BloodReleaseSummary {
                tag_name: tag,
                published_at,
                html_url,
                excerpt: release_excerpt(body, 500),
            },
        ));
    }
    newer.sort_by_key(|(ver, _)| *ver);
    Ok(newer.into_iter().map(|(_, s)| s).collect())
}

/// Builds a Markdown parity report comparing `base_tag` to `latest_tag`.
pub fn build_parity_markdown(
    repo: &str,
    base_tag: &str,
    latest_tag: &str,
    releases: &[BloodReleaseSummary],
) -> String {
    if releases.is_empty() {
        return format!(
            "# Upstream Blood Sync: Up to date ({})\n\nNo releases newer than `{}` found on `{}`.\n",
            base_tag, base_tag, repo
        );
    }
    let mut out = String::new();
    out.push_str(&format!("# Upstream Blood Sync: {} -> {}\n\n", base_tag, latest_tag));
    out.push_str(&format!("- **Upstream repo:** https://github.com/{}\n", repo));
    out.push_str(&format!(
        "- **Compare:** https://github.com/{}/compare/{}...{}\n",
        repo, base_tag, latest_tag
    ));
    out.push_str(&format!("- **New releases:** {}\n\n", releases.len()));
    out.push_str("## Release Summaries\n\n");
    for r in releases {
        out.push_str(&format!(
            "### [{}]({}) ({})\n\n{}\n\n",
            r.tag_name, r.html_url, r.published_at, r.excerpt
        ));
    }
    out.push_str("## Parity Checklist\n\n");
    out.push_str("- [ ] Review breaking changes / `UPGRADE.md` / `skills/blood/SKILL.md`\n");
    out.push_str("- [ ] Port relevant updates into verified `fang_core/*.fg` kernels\n");
    out.push_str("- [ ] Pass `cargo clippy --no-deps --all-targets -- -D warnings` & `cargo test`\n");
    out.push_str(&format!(
        "- [ ] Run `fang-blood update --mark-blood-synced {}`\n",
        latest_tag
    ));
    out
}

/// Resolves the `fang-blood` repository root from an explicit path, CWD, or executable location.
pub fn resolve_repo_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    if cwd.join("upstream-blood.json").exists() {
        return cwd;
    }
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors() {
            if anc.join("upstream-blood.json").exists() {
                return anc.to_path_buf();
            }
        }
    }
    cwd
}

fn find_fang_repo_dir(fang_blood_dir: &Path) -> PathBuf {
    if let Ok(ov) = std::env::var("FANG_REPO_DIR") {
        if !ov.trim().is_empty() {
            return PathBuf::from(ov.trim());
        }
    }
    match fang_blood_dir.parent() {
        Some(parent) => parent.join("fang"),
        None => PathBuf::from("../fang"),
    }
}

fn curl_get(url: &str) -> Result<String, String> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-fsSL",
        "--max-time",
        "15",
        "-H",
        "Accept: application/vnd.github+json",
        "-H",
        "User-Agent: fang-blood-updater",
    ]);
    if let Ok(tok) = std::env::var("GITHUB_TOKEN") {
        if !tok.trim().is_empty() {
            cmd.arg("-H").arg(format!("Authorization: Bearer {}", tok.trim()));
        }
    }
    cmd.arg(url);
    let out = cmd
        .output()
        .map_err(|e| format!("failed to invoke curl: {}", e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("curl failed for {}", url)
        } else {
            format!("curl failed for {}: {}", url, stderr)
        });
    }
    String::from_utf8(out.stdout).map_err(|_| "response was not valid UTF-8".into())
}

fn git_cmd(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|e| format!("failed to invoke git: {}", e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("git {:?} failed", args)
        } else {
            stderr
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn git_status_summary(dir: &Path, fetch_online: bool) -> GitRepoState {
    if !dir.join(".git").exists() {
        return GitRepoState::missing(dir.to_path_buf());
    }
    let branch = git_cmd(dir, &["rev-parse", "--abbrev-ref", "HEAD"]).unwrap_or_default();
    let head = git_cmd(dir, &["rev-parse", "--short", "HEAD"]).unwrap_or_default();
    let dirty = git_cmd(dir, &["status", "--porcelain"])
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    let mut fetched = false;
    let mut error = None;
    if fetch_online {
        match git_cmd(dir, &["fetch", "--quiet", "origin"]) {
            Ok(_) => fetched = true,
            Err(e) => error = Some(e),
        }
    }
    let (mut ahead, mut behind) = (0u64, 0u64);
    let rev_spec = "HEAD...@{u}";
    if let Ok(counts) = git_cmd(dir, &["rev-list", "--left-right", "--count", rev_spec]) {
        let mut it = counts.split_whitespace();
        if let (Some(a), Some(b)) = (it.next(), it.next()) {
            ahead = a.parse::<u64>().unwrap_or(0);
            behind = b.parse::<u64>().unwrap_or(0);
        }
    }
    GitRepoState {
        present: true,
        path: dir.to_path_buf(),
        branch,
        head,
        dirty,
        ahead,
        behind,
        fetched,
        error,
    }
}

fn git_ff_pull(state: &GitRepoState, allow_dirty: bool) -> Result<String, String> {
    if !state.present {
        return Ok("missing".into());
    }
    if state.behind == 0 {
        return Ok("up_to_date".into());
    }
    if !update_kernel::can_apply_git_pull(state.dirty, allow_dirty) {
        return Ok("skipped_dirty".into());
    }
    if !update_kernel::can_fast_forward(state.ahead, state.behind) {
        return Ok("skipped_diverged".into());
    }
    git_cmd(&state.path, &["pull", "--ff-only"])?;
    Ok("pulled".into())
}

fn probe_cli_version(bin: &str) -> Option<String> {
    let out = Command::new(bin).arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return if err.is_empty() { None } else { Some(err) };
    }
    Some(text)
}

fn format_json_pretty(val: &JsonValue, indent: usize) -> String {
    let pad = "  ".repeat(indent);
    let inner = "  ".repeat(indent + 1);
    match val {
        JsonValue::Object(entries) if entries.is_empty() => "{}".into(),
        JsonValue::Object(entries) => {
            let mut lines = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let key_json = JsonValue::Str(k.clone()).to_json();
                lines.push(format!("{}{}: {}", inner, key_json, format_json_pretty(v, indent + 1)));
            }
            format!("{{\n{}\n{}}}", lines.join(",\n"), pad)
        }
        JsonValue::Array(items) if items.is_empty() => "[]".into(),
        JsonValue::Array(items) => {
            let mut lines = Vec::with_capacity(items.len());
            for item in items {
                lines.push(format!("{}{}", inner, format_json_pretty(item, indent + 1)));
            }
            format!("[\n{}\n{}]", lines.join(",\n"), pad)
        }
        other => other.to_json(),
    }
}

/// Updates `synced_tag` (and optionally `synced_published_at`) in `<repo_dir>/upstream-blood.json`.
pub fn mark_blood_synced_file(
    repo_dir: &Path,
    tag: &str,
    published_at: Option<&str>,
) -> Result<JsonValue, String> {
    if parse_semver3(tag).is_none() {
        return Err(format!("invalid SemVer tag '{}'", tag));
    }
    let manifest_path = repo_dir.join("upstream-blood.json");
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed reading '{}': {}", manifest_path.display(), e))?;
    let parsed = parse_json(&raw).map_err(|e| format!("invalid upstream-blood.json: {}", e))?;
    let JsonValue::Object(mut entries) = parsed else {
        return Err("upstream-blood.json must be a JSON object".into());
    };
    let set_field = |list: &mut Vec<(String, JsonValue)>, key: &str, value: JsonValue| {
        if let Some((_, slot)) = list.iter_mut().find(|(k, _)| k == key) {
            *slot = value;
        } else {
            list.push((key.to_string(), value));
        }
    };
    set_field(&mut entries, "synced_tag", JsonValue::Str(tag.to_string()));
    if let Some(pub_ts) = published_at {
        if !pub_ts.is_empty() {
            set_field(&mut entries, "synced_published_at", JsonValue::Str(pub_ts.to_string()));
        }
    }
    let updated = JsonValue::Object(entries);
    let rendered = format!("{}\n", format_json_pretty(&updated, 0));
    fs::write(&manifest_path, rendered.as_bytes())
        .map_err(|e| format!("failed writing '{}': {}", manifest_path.display(), e))?;
    Ok(updated)
}

fn check_or_apply_fang_side(opts: &DualUpdateOptions) -> (bool, JsonValue) {
    let fang_dir = find_fang_repo_dir(&opts.repo_dir);
    let fetch = !opts.offline;
    let fang_state = git_status_summary(&fang_dir, fetch);
    let self_state = git_status_summary(&opts.repo_dir, fetch);

    let mut warning: Option<String> = None;
    let mut latest_fang_release = String::new();
    let mut fang_release_newer = false;
    let installed_fang = probe_cli_version("fang").unwrap_or_default();
    if !opts.offline {
        match fang::update::fetch_latest_release(DEFAULT_FANG_REPO) {
            Ok(rel) => {
                latest_fang_release = rel.tag_name.clone();
                if let Some(cur) = installed_fang.split_whitespace().nth(1) {
                    fang_release_newer = fang::update::is_newer_version(cur, &rel.tag_name);
                }
            }
            Err(e) => warning = Some(e),
        }
    }

    let update_available = fang_state.behind > 0 || self_state.behind > 0 || fang_release_newer;
    let mut fang_action = "checked".to_string();
    let mut self_action = "checked".to_string();
    let mut install_status = "not_requested".to_string();

    if opts.apply {
        fang_action = git_ff_pull(&fang_state, opts.allow_dirty).unwrap_or_else(|e| format!("error: {}", e));
        self_action = git_ff_pull(&self_state, opts.allow_dirty).unwrap_or_else(|e| format!("error: {}", e));
        let pulled_any = fang_action == "pulled" || self_action == "pulled";
        if opts.no_install {
            install_status = "skipped_no_install".into();
        } else if !self_state.present {
            install_status = "skipped_no_repo".into();
        } else if pulled_any || opts.force_install {
            let status = Command::new("cargo")
                .args(["install", "--path"])
                .arg(&opts.repo_dir)
                .arg("--force")
                .output();
            install_status = match status {
                Ok(out) if out.status.success() => "reinstalled".into(),
                Ok(out) => format!("error: {}", String::from_utf8_lossy(&out.stderr).trim()),
                Err(e) => format!("error: {}", e),
            };
        } else {
            install_status = "skipped_up_to_date".into();
        }
    }

    let json = JsonValue::obj(vec![
        ("update_available", JsonValue::Bool(update_available)),
        ("fang_repo", fang_state.to_json(&fang_action)),
        ("fang_blood_repo", self_state.to_json(&self_action)),
        ("installed_fang_cli", JsonValue::Str(installed_fang)),
        ("latest_fang_release", JsonValue::Str(latest_fang_release)),
        ("fang_release_newer", JsonValue::Bool(fang_release_newer)),
        ("install_status", JsonValue::Str(install_status)),
        ("warning", warning.map(JsonValue::Str).unwrap_or(JsonValue::Null)),
    ]);
    (update_available, json)
}

fn check_or_apply_blood_side(opts: &DualUpdateOptions) -> (bool, JsonValue) {
    let manifest_path = opts.repo_dir.join("upstream-blood.json");
    let mut upstream_repo = DEFAULT_BLOOD_REPO.to_string();
    let mut synced_tag = "v0.0.0".to_string();
    let mut manifest_ok = false;

    if let Ok(raw) = fs::read_to_string(&manifest_path) {
        if let Ok(val) = parse_json(&raw) {
            if let Some(r) = val.get("upstream_repo").and_then(|v| v.as_str()) {
                upstream_repo = r.to_string();
            }
            if let Some(t) = val.get("synced_tag").and_then(|v| v.as_str()) {
                synced_tag = t.to_string();
            }
            manifest_ok = true;
        }
    }

    if let Some(ref target_tag) = opts.mark_blood_synced {
        let pub_ts = if opts.offline {
            None
        } else {
            let tag_url = format!("https://api.github.com/repos/{}/releases/tags/{}", upstream_repo, target_tag);
            curl_get(&tag_url)
                .ok()
                .and_then(|body| parse_json(&body).ok())
                .and_then(|v| v.get("published_at").and_then(|p| p.as_str()).map(|s| s.to_string()))
        };
        return match mark_blood_synced_file(&opts.repo_dir, target_tag, pub_ts.as_deref()) {
            Ok(_) => (
                false,
                JsonValue::obj(vec![
                    ("upstream_repo", JsonValue::Str(upstream_repo)),
                    ("marked_synced", JsonValue::Bool(true)),
                    ("synced_tag", JsonValue::Str(target_tag.clone())),
                    ("update_available", JsonValue::Bool(false)),
                ]),
            ),
            Err(e) => (
                false,
                JsonValue::obj(vec![
                    ("upstream_repo", JsonValue::Str(upstream_repo)),
                    ("marked_synced", JsonValue::Bool(false)),
                    ("update_available", JsonValue::Bool(false)),
                    ("error", JsonValue::Str(e)),
                ]),
            ),
        };
    }

    let base_tag = opts.since_blood.clone().unwrap_or_else(|| synced_tag.clone());
    let mut latest_tag = base_tag.clone();
    let mut new_releases: Vec<BloodReleaseSummary> = Vec::new();
    let mut warning: Option<String> = None;

    if !opts.offline {
        let api_url = std::env::var("BLOOD_UPDATE_API_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("https://api.github.com/repos/{}/releases?per_page=50", upstream_repo));
        match curl_get(&api_url).and_then(|body| parse_blood_releases_json(&body, &base_tag, 50)) {
            Ok(list) => {
                if let Some(last) = list.last() {
                    latest_tag = last.tag_name.clone();
                }
                new_releases = list;
            }
            Err(e) => warning = Some(e),
        }
    }

    let update_available = !new_releases.is_empty();
    let compare_url = format!("https://github.com/{}/compare/{}...{}", upstream_repo, base_tag, latest_tag);
    let sibling_blood = opts.repo_dir.parent().map(|p| p.join("blood-upstream"));
    let mut cached_files: Vec<String> = Vec::new();
    let mut report_path: Option<String> = None;
    let mut sibling_action = "not_present".to_string();
    let blood_cli = probe_cli_version("blood").unwrap_or_default();
    let mut blood_cli_action = "not_requested".to_string();

    if opts.apply && !opts.offline {
        if update_available {
            let cache_dir = opts.repo_dir.join(".blood-upstream-cache").join(&latest_tag);
            let _ = fs::create_dir_all(&cache_dir);
            for rel_path in ["README.md", "skills/blood/SKILL.md"] {
                let raw_url = format!("https://raw.githubusercontent.com/{}/{}/{}", upstream_repo, latest_tag, rel_path);
                if let Ok(text) = curl_get(&raw_url) {
                    let dest = cache_dir.join(rel_path);
                    if let Some(par) = dest.parent() {
                        let _ = fs::create_dir_all(par);
                    }
                    if fs::write(&dest, text.as_bytes()).is_ok() {
                        cached_files.push(dest.display().to_string());
                    }
                }
            }
            let report = build_parity_markdown(&upstream_repo, &base_tag, &latest_tag, &new_releases);
            let rpath = opts
                .repo_dir
                .join(".blood-upstream-cache")
                .join(format!("parity-{}-to-{}.md", base_tag, latest_tag));
            if let Some(par) = rpath.parent() {
                let _ = fs::create_dir_all(par);
            }
            if fs::write(&rpath, report.as_bytes()).is_ok() {
                report_path = Some(rpath.display().to_string());
            }
        }
        if let Some(sb) = sibling_blood.as_ref().filter(|p| p.join(".git").exists()) {
            let st = git_status_summary(sb, true);
            sibling_action = git_ff_pull(&st, opts.allow_dirty).unwrap_or_else(|e| format!("error: {}", e));
        }
        if opts.with_blood_cli {
            if blood_cli.is_empty() {
                blood_cli_action = "not_installed".into();
            } else if cfg!(target_os = "windows") {
                blood_cli_action = "manual_reinstall_required_on_windows".into();
            } else {
                blood_cli_action = match Command::new("blood").arg("update").output() {
                    Ok(out) if out.status.success() => "updated".into(),
                    Ok(out) => format!("error: {}", String::from_utf8_lossy(&out.stderr).trim()),
                    Err(e) => format!("error: {}", e),
                };
            }
        }
    }

    let rel_json = JsonValue::Array(
        new_releases
            .iter()
            .map(|r| {
                JsonValue::obj(vec![
                    ("tag_name", JsonValue::Str(r.tag_name.clone())),
                    ("published_at", JsonValue::Str(r.published_at.clone())),
                    ("html_url", JsonValue::Str(r.html_url.clone())),
                ])
            })
            .collect(),
    );
    let json = JsonValue::obj(vec![
        ("manifest_found", JsonValue::Bool(manifest_ok)),
        ("upstream_repo", JsonValue::Str(upstream_repo)),
        ("synced_tag", JsonValue::Str(synced_tag)),
        ("base_tag", JsonValue::Str(base_tag)),
        ("latest_tag", JsonValue::Str(latest_tag)),
        ("update_available", JsonValue::Bool(update_available)),
        ("new_count", JsonValue::Int(new_releases.len() as i64)),
        ("compare_url", JsonValue::Str(compare_url)),
        ("releases", rel_json),
        ("cached_files", JsonValue::Array(cached_files.into_iter().map(JsonValue::Str).collect())),
        ("report_path", report_path.map(JsonValue::Str).unwrap_or(JsonValue::Null)),
        ("sibling_blood_upstream", JsonValue::Str(sibling_action)),
        ("installed_blood_cli", JsonValue::Str(blood_cli)),
        ("blood_cli_action", JsonValue::Str(blood_cli_action)),
        ("warning", warning.map(JsonValue::Str).unwrap_or(JsonValue::Null)),
    ]);
    (update_available, json)
}

/// Runs dual-sided check/update across the Fang side and the upstream Blood side.
pub fn run_dual_update(opts: &DualUpdateOptions) -> Result<(bool, JsonValue), String> {
    let run_fang = matches!(opts.side, UpdateSide::Both | UpdateSide::Fang);
    let run_blood = matches!(opts.side, UpdateSide::Both | UpdateSide::Blood);

    let (fang_behind, fang_json) = if run_fang {
        check_or_apply_fang_side(opts)
    } else {
        (false, JsonValue::Null)
    };
    let (blood_behind, blood_json) = if run_blood {
        check_or_apply_blood_side(opts)
    } else {
        (false, JsonValue::Null)
    };

    let state_code = update_kernel::dual_update_state(fang_behind, blood_behind);
    let action_needed = match state_code {
        0 => "up_to_date",
        1 => "update_fang",
        2 => "sync_blood",
        _ => "update_both",
    };

    let mut next_steps: Vec<JsonValue> = Vec::new();
    if fang_behind && !opts.apply {
        next_steps.push(JsonValue::Str("fang-blood update apply --side fang".into()));
    }
    if blood_behind && !opts.apply {
        next_steps.push(JsonValue::Str("fang-blood update apply --side blood".into()));
    }
    if blood_behind && opts.apply {
        next_steps.push(JsonValue::Str(
            "Review cached parity report in .blood-upstream-cache/, port updates, test, then run: fang-blood update --mark-blood-synced <latest_tag>".into(),
        ));
    }

    let ok = true;
    let payload = JsonValue::obj(vec![
        ("ok", JsonValue::Bool(ok)),
        ("mode", JsonValue::Str(if opts.apply { "apply" } else { "check" }.into())),
        ("side", JsonValue::Str(opts.side.as_str().into())),
        ("repo_dir", JsonValue::Str(opts.repo_dir.display().to_string())),
        ("offline", JsonValue::Bool(opts.offline)),
        ("state_code", JsonValue::Int(state_code as i64)),
        ("action_needed", JsonValue::Str(action_needed.into())),
        ("fang_side", fang_json),
        ("blood_side", blood_json),
        ("next_steps", JsonValue::Array(next_steps)),
    ]);
    Ok((ok, payload))
}
