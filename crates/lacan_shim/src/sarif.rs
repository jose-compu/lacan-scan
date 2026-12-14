//! SARIF result fingerprints.
//!
//! A fingerprint identifies a finding by rule id, normalized path and the text
//! of the matched line, not by its line number, so code moving up or down does
//! not reopen a code-scanning alert. Only a hash leaves this module: no path and
//! no line text appear in the output.

use std::collections::HashMap;
use std::path::Path;

/// 128-bit FNV-1a. Stable across platforms and releases (no dependency, no seed).
fn fnv1a_128(bytes: &[u8]) -> u128 {
    const OFFSET: u128 = 0x6c62272e07bb014262b821756295c58d;
    const PRIME: u128 = 0x0000000001000000000000000000013B;
    let mut h = OFFSET;
    for b in bytes {
        h ^= *b as u128;
        h = h.wrapping_mul(PRIME);
    }
    h
}

/// Repo-relative, forward-slash path. A path under the working directory is made
/// relative to it; a leading `./` is dropped.
pub fn normalize_fingerprint_path(path: &str) -> String {
    let mut p = path.replace('\\', "/");
    if Path::new(&p).is_absolute() {
        if let Ok(cwd) = std::env::current_dir() {
            let cwd = cwd.to_string_lossy().replace('\\', "/");
            let prefix = format!("{}/", cwd.trim_end_matches('/'));
            if let Some(rest) = p.strip_prefix(&prefix) {
                p = rest.to_string();
            }
        }
    }
    while let Some(rest) = p.strip_prefix("./") {
        p = rest.to_string();
    }
    p
}

/// Line text with surrounding whitespace removed and inner runs collapsed, so
/// re-indenting a line keeps its fingerprint.
pub fn normalize_fingerprint_line(line: &str) -> String {
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `occurrence` separates identical (rule, path, line text) findings in one file.
pub fn fingerprint_for(rule_id: &str, path: &str, line_text: &str, occurrence: i64) -> String {
    let key = format!(
        "{}\u{0}{}\u{0}{}\u{0}{}",
        rule_id,
        normalize_fingerprint_path(path),
        normalize_fingerprint_line(line_text),
        occurrence
    );
    format!("{:032x}", fnv1a_128(key.as_bytes()))
}

fn line_at(text: &str, line: i64) -> &str {
    if line < 1 {
        return "";
    }
    text.lines().nth((line - 1) as usize).unwrap_or("")
}

/// One fingerprint per finding, in input order. Each file is read once.
pub fn sarif_fingerprints(ids: &[String], files: &[String], lines: &[i64]) -> Vec<String> {
    let mut texts: HashMap<&str, String> = HashMap::new();
    let mut seen: HashMap<(String, String, String), i64> = HashMap::new();
    let n = ids.len().min(files.len()).min(lines.len());
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let file = files[i].as_str();
        let text = texts
            .entry(file)
            .or_insert_with(|| crate::read_text(file, 0));
        let line_text = normalize_fingerprint_line(line_at(text, lines[i]));
        let key = (ids[i].clone(), normalize_fingerprint_path(file), line_text.clone());
        let k = seen.entry(key).or_insert(0);
        out.push(fingerprint_for(&ids[i], file, &line_text, *k));
        *k += 1;
    }
    out
}

/// SARIF `security-severity` score GitHub uses to sort alerts.
pub fn sarif_security_severity(severity: &str) -> String {
    match severity {
        "CRITICAL" => "9.5",
        "HIGH" => "8.0",
        "MEDIUM" => "5.5",
        _ => "3.0",
    }
    .to_string()
}

/// `{ key: val }` for a key that is not a Crisp identifier (`lacanFingerprint/v1`).
pub fn json_object_str(key: &str, val: &str) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(key.to_string(), serde_json::Value::String(val.to_string()));
    serde_json::Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tmp_file(name: &str, body: &str) -> String {
        let dir = std::env::temp_dir().join(format!("lacan-sarif-{}-{}", std::process::id(), name));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("x.sh");
        fs::write(&p, body).unwrap();
        p.to_string_lossy().to_string()
    }

    fn v(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn fingerprint_is_32_hex_chars() {
        let fp = fingerprint_for("AIS008", "scripts/setup.sh", "load model", 0);
        assert_eq!(fp.len(), 32);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn fingerprint_hides_path_and_text() {
        let fp = fingerprint_for("AIS008", "/home/u/repo/secret.sh", "TOKEN=sk-abc123 load model", 0);
        assert!(!fp.contains("home"));
        assert!(!fp.contains("sk-abc123"));
        assert!(!fp.contains("AIS008"));
    }

    #[test]
    fn fingerprint_ignores_dot_slash_and_indentation() {
        let a = fingerprint_for("AIS008", "./scripts/setup.sh", "load model", 0);
        let b = fingerprint_for("AIS008", "scripts/setup.sh", "    load   model  ", 0);
        assert_eq!(a, b);
        let c = fingerprint_for("AIS008", "scripts\\setup.sh", "load model", 0);
        assert_eq!(a, c);
    }

    #[test]
    fn fingerprint_changes_with_rule_path_text_or_occurrence() {
        let base = fingerprint_for("AIS008", "a.sh", "load model", 0);
        assert_ne!(base, fingerprint_for("AIS001", "a.sh", "load model", 0));
        assert_ne!(base, fingerprint_for("AIS008", "b.sh", "load model", 0));
        assert_ne!(base, fingerprint_for("AIS008", "a.sh", "load other", 0));
        assert_ne!(base, fingerprint_for("AIS008", "a.sh", "load model", 1));
    }

    #[test]
    fn inserting_lines_above_keeps_fingerprint() {
        let before = tmp_file("before", "#!/bin/sh\nrun_installer()\n");
        let after = tmp_file("after", "#!/bin/sh\n# new comment\necho hi\n\nrun_installer()\n");
        let a = sarif_fingerprints(&v(&["AIS008"]), std::slice::from_ref(&before), &[2]);
        // Same file name under a different temp dir: compare through the same path.
        fs::write(&before, fs::read_to_string(&after).unwrap()).unwrap();
        let b = sarif_fingerprints(&v(&["AIS008"]), std::slice::from_ref(&before), &[5]);
        assert_eq!(a, b);
        let moved_wrong = sarif_fingerprints(&v(&["AIS008"]), &[before], &[3]);
        assert_ne!(a, moved_wrong);
    }

    #[test]
    fn identical_lines_get_distinct_stable_fingerprints() {
        let p = tmp_file("dup", "load model\nload model\n");
        let fps = sarif_fingerprints(&v(&["AIS008", "AIS008"]), &[p.clone(), p.clone()], &[1, 2]);
        assert_eq!(fps.len(), 2);
        assert_ne!(fps[0], fps[1]);
        let again = sarif_fingerprints(&v(&["AIS008", "AIS008"]), &[p.clone(), p], &[1, 2]);
        assert_eq!(fps, again);
    }

    #[test]
    fn whole_file_findings_and_missing_files_still_fingerprint() {
        let fps = sarif_fingerprints(
            &v(&["AIS202", "AIS001"]),
            &v(&["/nonexistent/lacan/model.bin", "/nonexistent/lacan/.git/hooks/pre-commit"]),
            &[0, 99],
        );
        assert_eq!(fps.len(), 2);
        assert_ne!(fps[0], fps[1]);
    }

    #[test]
    fn security_severity_scores() {
        assert_eq!(sarif_security_severity("CRITICAL"), "9.5");
        assert_eq!(sarif_security_severity("HIGH"), "8.0");
        assert_eq!(sarif_security_severity("MEDIUM"), "5.5");
        assert_eq!(sarif_security_severity("LOW"), "3.0");
    }

    #[test]
    fn json_object_str_allows_any_key() {
        let o = json_object_str("lacanFingerprint/v1", "ab");
        assert_eq!(o["lacanFingerprint/v1"], "ab");
    }
}
