use std::fs;
use std::path::{Path, PathBuf};

use fang::json::JsonValue;
use fang_blood::mcp::dispatch_tool_stateless;
use fang_blood::updater::{
    build_parity_markdown, mark_blood_synced_file, parse_blood_releases_json, parse_semver3,
    run_dual_update, DualUpdateOptions, UpdateSide,
};
use fang_blood::verified_kernel::update_kernel;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "fang_blood_dual_update_{}_{}",
        name,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn update_kernel_verified_predicates() {
    assert!(update_kernel::semver_is_newer(0, 0, 9, 0, 0, 10));
    assert!(!update_kernel::semver_is_newer(0, 0, 28, 0, 0, 28));
    assert!(update_kernel::semver_is_newer(0, 0, 28, 0, 1, 0));
    assert!(update_kernel::semver_is_newer(0, 9, 9, 1, 0, 0));
    assert!(!update_kernel::semver_is_newer(1, 0, 0, 0, 9, 9));

    assert_eq!(update_kernel::dual_update_state(false, false), 0);
    assert_eq!(update_kernel::dual_update_state(true, false), 1);
    assert_eq!(update_kernel::dual_update_state(false, true), 2);
    assert_eq!(update_kernel::dual_update_state(true, true), 3);

    assert!(update_kernel::can_apply_git_pull(false, false));
    assert!(!update_kernel::can_apply_git_pull(true, false));
    assert!(update_kernel::can_apply_git_pull(true, true));

    assert!(update_kernel::can_fast_forward(0, 2));
    assert!(!update_kernel::can_fast_forward(1, 2));
    assert!(!update_kernel::can_fast_forward(0, 0));

    assert_eq!(update_kernel::clamp_release_scan(0), 1);
    assert_eq!(update_kernel::clamp_release_scan(25), 25);
    assert_eq!(update_kernel::clamp_release_scan(999), 50);
}

#[test]
fn parses_and_sorts_blood_releases_numerically() {
    assert_eq!(parse_semver3("v0.0.28"), Some((0, 0, 28)));
    assert_eq!(parse_semver3("0.1.2-rc1"), Some((0, 1, 2)));
    assert_eq!(parse_semver3("invalid"), None);

    let raw = r#"[
        {"tag_name":"v0.0.10","draft":false,"published_at":"2026-12-30T10:00:00Z","html_url":"https://example/10","body":"Intro\n\n## Highlights\n\nFeature 10"},
        {"tag_name":"v0.0.11","draft":true,"published_at":"2026-12-30T11:00:00Z","html_url":"https://example/11","body":"Draft"},
        {"tag_name":"v0.0.9","draft":false,"published_at":"2026-12-29T10:00:00Z","html_url":"https://example/9","body":"Feature 9"},
        {"tag_name":"v0.0.8","draft":false,"published_at":"2026-12-28T10:00:00Z","html_url":"https://example/8","body":"Old"}
    ]"#;
    let parsed = parse_blood_releases_json(raw, "v0.0.8", 25).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].tag_name, "v0.0.9");
    assert_eq!(parsed[1].tag_name, "v0.0.10");
    assert!(parsed[1].excerpt.starts_with("## Highlights"));

    let md = build_parity_markdown("anomalyco/blood", "v0.0.8", "v0.0.10", &parsed);
    assert!(md.contains("compare/v0.0.8...v0.0.10"));
    assert!(md.contains("fang-blood update --mark-blood-synced v0.0.10"));
}

#[test]
fn mark_blood_synced_roundtrip() {
    let dir = temp_dir("mark");
    let manifest = dir.join("upstream-blood.json");
    fs::write(
        &manifest,
        "{\n  \"upstream_repo\": \"anomalyco/blood\",\n  \"synced_tag\": \"v0.0.28\",\n  \"synced_published_at\": \"2026-12-30T09:29:24Z\"\n}\n",
    )
    .unwrap();
    let updated = mark_blood_synced_file(&dir, "v0.0.29", Some("2026-12-31T12:00:00Z")).unwrap();
    assert_eq!(updated.get("synced_tag").and_then(|v| v.as_str()), Some("v0.0.29"));
    assert_eq!(
        updated.get("synced_published_at").and_then(|v| v.as_str()),
        Some("2026-12-31T12:00:00Z")
    );
    let reread = fs::read_to_string(&manifest).unwrap();
    assert!(reread.contains("\"v0.0.29\""));
    assert!(!reread.contains("\r\n"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn dual_update_offline_and_mcp_dispatch() {
    let opts = DualUpdateOptions {
        repo_dir: Path::new(".").to_path_buf(),
        side: UpdateSide::Both,
        apply: false,
        offline: true,
        allow_dirty: false,
        no_install: true,
        force_install: false,
        with_blood_cli: false,
        since_blood: None,
        mark_blood_synced: None,
    };
    let (ok, json) = run_dual_update(&opts).unwrap();
    assert!(ok);
    assert_eq!(json.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(json.get("action_needed").and_then(|v| v.as_str()), Some("up_to_date"));
    assert!(json.get("fang_side").is_some());
    assert!(json.get("blood_side").is_some());

    let mcp_res = dispatch_tool_stateless(
        "fb_update",
        &JsonValue::obj(vec![
            ("mode", JsonValue::Str("check".into())),
            ("side", JsonValue::Str("both".into())),
            ("offline", JsonValue::Bool(true)),
        ]),
    )
    .unwrap();
    assert_eq!(mcp_res.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(mcp_res.get("side").and_then(|v| v.as_str()), Some("both"));
}
