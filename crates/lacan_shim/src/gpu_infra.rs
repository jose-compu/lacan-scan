//! AIS503, AIS505, AIS506: GPU and inference infrastructure (v12.1).
//!
//! AIS503 (experimental): an inference server (vLLM, llama.cpp server,
//! text-generation-inference, Ollama, Triton) listens on all interfaces with
//! no API key in the same Dockerfile, compose service, Kubernetes document or
//! script, or a compose file publishes a server image's port on all host
//! interfaces with no key.
//! AIS505 (experimental): a GPU image sets the dynamic loader up to load
//! attacker-chosen code: LD_PRELOAD in a multi-variable ENV (AIS501 covers
//! "ENV LD_PRELOAD"), a write to /etc/ld.so.preload, or LD_LIBRARY_PATH with
//! an empty, relative or world-writable entry.
//! AIS506 (experimental): NVIDIA Container Toolkit pinned below 1.17.8
//! (CVE-2025-23266, CVE-2025-23359, CVE-2024-0132).

use regex::Regex;
use std::sync::LazyLock;

fn norm(path: &str) -> String {
    path.replace('\\', "/").to_ascii_lowercase()
}

fn base_ext(p: &str) -> (&str, &str) {
    let base = p.rsplit('/').next().unwrap_or("");
    let ext = base.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    (base, ext)
}

fn excluded(p: &str) -> bool {
    let q = format!("/{p}");
    [
        "/test/",
        "/tests/",
        "/__tests__/",
        "/testdata/",
        "/example/",
        "/examples/",
        "/sample/",
        "/samples/",
        "/docs/",
        "/doc/",
    ]
    .iter()
    .any(|d| q.contains(d))
}

#[derive(PartialEq, Clone, Copy)]
enum Kind {
    Docker,
    Compose,
    Yaml,
    Shell,
    Other,
}

fn kind(path: &str) -> Option<Kind> {
    let p = norm(path);
    if excluded(&p) {
        return None;
    }
    let (base, ext) = base_ext(&p);
    if base == "dockerfile"
        || base == "containerfile"
        || base.starts_with("dockerfile.")
        || base.starts_with("containerfile.")
        || ext == "dockerfile"
    {
        return Some(Kind::Docker);
    }
    let yaml = ext == "yml" || ext == "yaml";
    if yaml && (base.starts_with("docker-compose") || base.starts_with("compose")) {
        return Some(Kind::Compose);
    }
    if yaml {
        return Some(Kind::Yaml);
    }
    if matches!(ext, "sh" | "bash" | "zsh") {
        return Some(Kind::Shell);
    }
    if matches!(ext, "tf" | "tofu" | "hcl" | "j2" | "cfg" | "ini" | "conf") || base == "user-data" {
        return Some(Kind::Other);
    }
    None
}

fn comment(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with('#') || t.starts_with("//")
}

// ---------------------------------------------------------------- AIS503

/// One server row: how to recognise it, how it binds every interface, and
/// the options or variables that set an API key.
pub(crate) struct Server {
    pub name: &'static str,
    marker: &'static str,
    bind: &'static str,
    pub keys: &'static [&'static str],
}

const ALL_IF: &str = r#"(?:0\.0\.0\.0|::|\[::\])(?:[\s:/'",\]]|$)"#;

/// Key option names per server (documented flags and environment variables).
pub(crate) const SERVERS: &[Server] = &[
    Server {
        name: "vLLM",
        marker: r"\bvllm\s+serve\b|vllm\.entrypoints\.openai\.api_server|\bvllm/vllm-openai\b",
        bind: r"--host(?:\s+|=)",
        keys: &["--api-key", "VLLM_API_KEY"],
    },
    Server {
        name: "llama.cpp server",
        marker: r"\bllama-server\b|llama\.cpp:server|\bggml-org/llama\.cpp\b|\bggerganov/llama\.cpp\b",
        bind: r"--host(?:\s+|=)|\bLLAMA_ARG_HOST\s*[=:]?\s*(?:value:\s*)?",
        keys: &[
            "--api-key",
            "--api-key-file",
            "LLAMA_API_KEY",
            "LLAMA_ARG_API_KEY",
        ],
    },
    Server {
        name: "text-generation-inference",
        marker: r"\btext-generation-launcher\b|huggingface/text-generation-inference\b",
        bind: r"--hostname(?:\s+|=)",
        keys: &["--api-key", "API_KEY"],
    },
    Server {
        name: "Ollama",
        marker: r"\bollama\s+serve\b|\bollama/ollama\b",
        bind: r"\bOLLAMA_HOST\s*[=:]?\s*(?:value:\s*)?(?:https?://)?",
        keys: &[],
    },
    Server {
        name: "Triton",
        marker: r"\btritonserver\b",
        bind: r"--(?:http|grpc)-address(?:\s+|=)",
        keys: &["--http-restricted-api", "--grpc-restricted-protocol"],
    },
];

struct Compiled {
    marker: Regex,
    bind: Regex,
    keys: Vec<Regex>,
}

static COMPILED: LazyLock<Vec<Compiled>> = LazyLock::new(|| {
    SERVERS
        .iter()
        .map(|s| Compiled {
            marker: Regex::new(&format!("(?i){}", s.marker)).unwrap(),
            bind: Regex::new(&format!("(?:{}){}", s.bind, ALL_IF)).unwrap(),
            keys: s
                .keys
                .iter()
                .map(|k| {
                    if k.starts_with("--") {
                        Regex::new(&format!(r"(?:^|\s){}(?:\s|=|$)", regex::escape(k))).unwrap()
                    } else {
                        Regex::new(&format!(
                            r"(?:^|[^A-Za-z0-9_]){}(?:[^A-Za-z0-9_]|$)",
                            regex::escape(k)
                        ))
                        .unwrap()
                    }
                })
                .collect(),
        })
        .collect()
});

static BIND_VALUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"0\.0\.0\.0|(?:^|[\s"'=\[])::(?:[\s"'\]:]|$)"#).unwrap());

/// A unit flattened to one line: list dashes, quotes, brackets and commas
/// removed, so "--host 0.0.0.0", ["--host", "0.0.0.0"] and a YAML list read
/// the same.
fn flat(lines: &[(usize, &str)]) -> String {
    let mut s = String::new();
    for (_, l) in lines {
        if comment(l) {
            continue;
        }
        let mut t = l.trim().trim_end_matches('\\').trim();
        while let Some(r) = t.strip_prefix("- ") {
            t = r.trim_start();
        }
        let t: String = t
            .chars()
            .map(|c| {
                if matches!(c, '"' | '\'' | '[' | ']' | ',') {
                    ' '
                } else {
                    c
                }
            })
            .collect();
        s.push(' ');
        s.push_str(&t);
    }
    s.push(' ');
    s
}

fn first_line(lines: &[(usize, &str)], re: &Regex) -> Option<usize> {
    lines
        .iter()
        .find(|(_, l)| !comment(l) && re.is_match(l))
        .map(|(n, _)| *n)
}

static PORTS_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*ports\s*:").unwrap());
static PORT_SHORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*-\s*["']?((?:[0-9.]+|\[[0-9a-fA-F:]+\]|localhost):)?\d+(?:-\d+)?:\d+"#)
        .unwrap()
});
static PORT_PUBLISHED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*-?\s*published\s*:").unwrap());
static HOST_IP_LOOPBACK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"host_ip\s*:\s*["']?(?:127\.|localhost|::1|\[::1\])"#).unwrap());

fn loopback(ip: &str) -> bool {
    let ip = ip.trim_end_matches(':');
    ip.starts_with("127.") || ip == "localhost" || ip == "[::1]"
}

/// Line of a port published on every host interface, or None.
fn public_port(lines: &[(usize, &str)]) -> Option<usize> {
    let host_loop = lines.iter().any(|(_, l)| HOST_IP_LOOPBACK.is_match(l));
    let mut in_ports = false;
    let mut ports_indent = 0usize;
    for (n, l) in lines {
        if comment(l) || l.trim().is_empty() {
            continue;
        }
        let ind = l.len() - l.trim_start().len();
        if PORTS_KEY.is_match(l) {
            in_ports = true;
            ports_indent = ind;
            continue;
        }
        if in_ports {
            if ind <= ports_indent && !l.trim_start().starts_with('-') {
                in_ports = false;
                continue;
            }
            if let Some(c) = PORT_SHORT.captures(l) {
                match c.get(1) {
                    Some(ip) if loopback(ip.as_str()) => {}
                    _ => return Some(*n),
                }
            } else if PORT_PUBLISHED.is_match(l) && !host_loop {
                return Some(*n);
            }
        }
    }
    None
}

fn units(text: &str, k: Kind) -> Vec<Vec<(usize, &str)>> {
    let all: Vec<(usize, &str)> = text.lines().enumerate().map(|(i, l)| (i + 1, l)).collect();
    match k {
        Kind::Compose => {
            // One unit per service under the top-level "services:" key.
            let mut out: Vec<Vec<(usize, &str)>> = Vec::new();
            let mut in_services = false;
            let mut svc_indent: Option<usize> = None;
            for &(n, l) in &all {
                if l.trim().is_empty() || comment(l) {
                    if let Some(u) = out.last_mut() {
                        u.push((n, l));
                    }
                    continue;
                }
                let ind = l.len() - l.trim_start().len();
                if ind == 0 {
                    in_services = l.trim_end() == "services:";
                    svc_indent = None;
                    continue;
                }
                if !in_services {
                    continue;
                }
                let si = *svc_indent.get_or_insert(ind);
                if ind == si {
                    out.push(vec![(n, l)]);
                } else if let Some(u) = out.last_mut() {
                    u.push((n, l));
                }
            }
            out
        }
        Kind::Yaml => {
            let mut out = vec![Vec::new()];
            for &(n, l) in &all {
                if l.trim_end() == "---" {
                    out.push(Vec::new());
                } else {
                    out.last_mut().unwrap().push((n, l));
                }
            }
            out
        }
        _ => vec![all],
    }
}

fn exposed_hits(path: &str, text: &str) -> Vec<(usize, String)> {
    let k = match kind(path) {
        Some(k) if k != Kind::Other => k,
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for unit in units(text, k) {
        let f = flat(&unit);
        for (s, c) in SERVERS.iter().zip(COMPILED.iter()) {
            if !c.marker.is_match(&f) {
                continue;
            }
            if c.keys.iter().any(|kr| kr.is_match(&f)) {
                continue;
            }
            let no_key = s.keys.is_empty();
            let keys = s.keys.join(" or ");
            if c.bind.is_match(&f) {
                let line = first_line(&unit, &BIND_VALUE)
                    .or_else(|| first_line(&unit, &c.marker))
                    .unwrap_or(unit.first().map(|u| u.0).unwrap_or(1));
                let fix = if no_key {
                    format!("{} has no built-in API key, so bind it to 127.0.0.1 or put it behind an authenticating proxy", s.name)
                } else {
                    format!("set {keys}")
                };
                out.push((
                    line,
                    format!(
                        "{} listens on all interfaces with no API key; {fix}",
                        s.name
                    ),
                ));
                break;
            }
            if k == Kind::Compose {
                if let Some(line) = public_port(&unit) {
                    let fix = if no_key {
                        format!("{} has no built-in API key, so publish it on 127.0.0.1 or put it behind an authenticating proxy", s.name)
                    } else {
                        format!("set {keys} or publish it on 127.0.0.1")
                    };
                    out.push((
                        line,
                        format!(
                            "{} port is published on all host interfaces with no API key; {fix}",
                            s.name
                        ),
                    ));
                    break;
                }
            }
        }
    }
    out.sort_by_key(|h| h.0);
    out
}

// ---------------------------------------------------------------- AIS505

static GPU_IMAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^\s*FROM\s+(?:--\S+\s+)*\S*(?:nvidia/|nvcr\.io/|cuda|-gpu\b|rocm/)|^\s*ENV\s+.*\b(?:NVIDIA_VISIBLE_DEVICES|NVIDIA_DRIVER_CAPABILITIES)\b").unwrap()
});
static ENV_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^\s*ENV\s+").unwrap());
static ENV_PRELOAD_FIRST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\s*ENV\s+LD_PRELOAD(?:\s|=)").unwrap());
static ENV_PRELOAD_ANY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\sLD_PRELOAD\s*=").unwrap());
static LDLP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bLD_LIBRARY_PATH(?:\s*=\s*|\s+)("[^"]*"|'[^']*'|\S+)"#).unwrap()
});
static PRELOAD_WRITE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*RUN\b.*(?:>>?\s*/etc/ld\.so\.preload\b|\btee\s+(?:-a\s+)?/etc/ld\.so\.preload\b|\b(?:cp|mv|install|ln)\s+(?:-\S+\s+)*\S+\s+/etc/ld\.so\.preload\b)|^\s*(?:COPY|ADD)\b.*\s/etc/ld\.so\.preload\s*$|^\s*(?:COPY|ADD)\b.*\bld\.so\.preload\s+/etc/?\s*$").unwrap()
});

fn logical(text: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut cur: Option<(usize, String)> = None;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim_end();
        if cur.is_none() && comment(line) {
            continue;
        }
        let (cont, body) = match line.strip_suffix('\\') {
            Some(b) => (true, b),
            None => (false, line),
        };
        match cur.as_mut() {
            Some((_, s)) => {
                s.push(' ');
                s.push_str(body.trim_start());
            }
            None => cur = Some((i + 1, body.to_string())),
        }
        if !cont {
            out.extend(cur.take());
        }
    }
    out.extend(cur);
    out
}

fn bad_lib_entry(value: &str) -> Option<String> {
    let v = value.trim_matches(|c| c == '"' || c == '\'');
    let parts: Vec<&str> = v.split(':').collect();
    for p in &parts {
        let p = p.trim();
        if p.is_empty() {
            // A literal empty entry means the current directory.
            return Some("an empty entry (the current directory)".into());
        }
        if p.starts_with('$') {
            continue;
        }
        if !p.starts_with('/') {
            return Some(format!("the relative entry '{p}'"));
        }
        let lp = p.trim_end_matches('/');
        if ["/tmp", "/var/tmp", "/dev/shm"]
            .iter()
            .any(|w| lp == *w || lp.starts_with(&format!("{w}/")))
        {
            return Some(format!("the world-writable entry '{p}'"));
        }
    }
    None
}

fn loader_hits(path: &str, text: &str) -> Vec<(usize, String)> {
    if kind(path) != Some(Kind::Docker) || !GPU_IMAGE.is_match(text) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (n, l) in logical(text) {
        if ENV_LINE.is_match(&l) {
            if !ENV_PRELOAD_FIRST.is_match(&l) && ENV_PRELOAD_ANY.is_match(&l) {
                out.push((n, "GPU image sets LD_PRELOAD inside a multi-variable ENV; the NVIDIA runtime hooks honour it (CVE-2025-23266 class)".into()));
                continue;
            }
            if let Some(c) = LDLP.captures(&l) {
                if let Some(why) = bad_lib_entry(&c[1]) {
                    out.push((n, format!("GPU image LD_LIBRARY_PATH has {why}, so a library planted there loads first")));
                    continue;
                }
            }
        }
        if PRELOAD_WRITE.is_match(&l) {
            out.push((n, "GPU image writes /etc/ld.so.preload, which loads a library into every process in the container".into()));
        }
    }
    out
}

// ---------------------------------------------------------------- AIS506

static TOOLKIT_PIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?ix)
        (?:\b(?:nvidia-container-toolkit(?:-base)?|libnvidia-container1|libnvidia-container-tools)\s*(?:=|-)\s*
          | \bnvidia[_-]container[_-]toolkit[_-]version\s*[=:]\s*["']?
          | \bnvcr\.io/nvidia/k8s/container-toolkit:
        )v?(\d+)\.(\d+)\.(\d+)"#,
    )
    .unwrap()
});
static TOOLKIT_BLOCK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*toolkit\s*:\s*$").unwrap());
static VERSION_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s*version\s*:\s*["']?v?(\d+)\.(\d+)\.(\d+)"#).unwrap());

/// Fixed releases: CVE-2024-0132 in 1.16.2, CVE-2025-23359 in 1.17.4,
/// CVE-2025-23266 in 1.17.8.
pub(crate) fn toolkit_cves(v: (u32, u32, u32)) -> Vec<&'static str> {
    let mut c = Vec::new();
    if v.0 != 1 {
        return c;
    }
    if v < (1, 17, 8) {
        c.push("CVE-2025-23266");
    }
    if v < (1, 17, 4) {
        c.push("CVE-2025-23359");
    }
    if v < (1, 16, 2) {
        c.push("CVE-2024-0132");
    }
    c
}

fn ver(c: &regex::Captures) -> (u32, u32, u32) {
    let p = |i: usize| c[i].parse::<u32>().unwrap_or(0);
    (p(1), p(2), p(3))
}

fn toolkit_hits(path: &str, text: &str) -> Vec<(usize, String)> {
    if kind(path).is_none() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    for (i, l) in lines.iter().enumerate() {
        if comment(l) {
            continue;
        }
        let mut found: Option<(u32, u32, u32)> = TOOLKIT_PIN.captures(l).map(|c| ver(&c));
        if found.is_none() {
            if let Some(c) = VERSION_KEY.captures(l) {
                let ind = l.len() - l.trim_start().len();
                let parent = lines[..i]
                    .iter()
                    .rev()
                    .filter(|p| !p.trim().is_empty() && !comment(p))
                    .find(|p| p.len() - p.trim_start().len() < ind);
                if parent.map(|p| TOOLKIT_BLOCK.is_match(p)).unwrap_or(false) {
                    found = Some(ver(&c));
                }
            }
        }
        if let Some(v) = found {
            let cves = toolkit_cves(v);
            if !cves.is_empty() {
                out.push((
                    i + 1,
                    format!(
                        "NVIDIA Container Toolkit {}.{}.{} is affected by {}; use 1.17.8 or later",
                        v.0,
                        v.1,
                        v.2,
                        cves.join(", ")
                    ),
                ));
            }
        }
    }
    out
}

// ---------------------------------------------------------------- surface

fn rule_hits(rule: &str, path: &str, text: &str) -> Vec<(usize, String)> {
    match rule.to_ascii_uppercase().as_str() {
        "AIS503" => exposed_hits(path, text),
        "AIS505" => loader_hits(path, text),
        "AIS506" => toolkit_hits(path, text),
        _ => Vec::new(),
    }
}

/// 1-based line of the first AIS503/AIS505/AIS506 hit, or 0.
pub fn infra_line(rule: &str, path: &str, text: &str) -> i64 {
    rule_hits(rule, path, text)
        .first()
        .map(|h| h.0 as i64)
        .unwrap_or(0)
}

/// Detail of the first hit (for the finding message), or "".
pub fn infra_detail(rule: &str, path: &str, text: &str) -> String {
    rule_hits(rule, path, text)
        .into_iter()
        .next()
        .map(|h| h.1)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(server: &str, extra: &str) -> String {
        format!("FROM python:3.12\nCMD {server} --host 0.0.0.0 --port 8000{extra}\n")
    }

    #[test]
    fn key_table_one_row_each() {
        let launch = [
            ("vLLM", "vllm serve m"),
            ("llama.cpp server", "llama-server -m m.gguf"),
            ("Triton", "tritonserver --model-repository=/m"),
        ];
        for (name, l) in launch {
            let s = SERVERS.iter().find(|s| s.name == name).unwrap();
            let bind = if name == "Triton" {
                format!("FROM x\nCMD {l} --http-address=0.0.0.0\n")
            } else {
                cmd(l, "")
            };
            assert_eq!(
                infra_line("AIS503", "Dockerfile", &bind),
                2,
                "{name} unkeyed"
            );
            for k in s.keys {
                let keyed = if k.starts_with("--") {
                    format!("{} {k} x\n", bind.trim_end())
                } else {
                    format!("{}ENV {k}=x\n", bind)
                };
                assert_eq!(infra_line("AIS503", "Dockerfile", &keyed), 0, "{name} {k}");
            }
        }
        let tgi = SERVERS
            .iter()
            .find(|s| s.name == "text-generation-inference")
            .unwrap();
        let t = "FROM x\nCMD text-generation-launcher --hostname 0.0.0.0 --model-id m\n";
        assert_eq!(infra_line("AIS503", "Dockerfile", t), 2);
        for k in tgi.keys {
            let keyed = if k.starts_with("--") {
                format!("{}{k} x\n", t)
            } else {
                format!("{t}ENV {k}=x\n")
            };
            assert_eq!(infra_line("AIS503", "Dockerfile", &keyed), 0, "tgi {k}");
        }
        let ollama = SERVERS.iter().find(|s| s.name == "Ollama").unwrap();
        assert!(ollama.keys.is_empty());
        let o = "FROM ollama/ollama\nENV OLLAMA_HOST=0.0.0.0:11434\n";
        assert_eq!(infra_line("AIS503", "Dockerfile", o), 2);
        assert!(infra_detail("AIS503", "Dockerfile", o).contains("no built-in API key"));
    }

    #[test]
    fn exposed_clean() {
        assert_eq!(
            infra_line(
                "AIS503",
                "Dockerfile",
                "FROM x\nCMD vllm serve m --host 127.0.0.1\n"
            ),
            0
        );
        assert_eq!(
            infra_line(
                "AIS503",
                "Dockerfile",
                "FROM x\nCMD [\"vllm\", \"serve\", \"m\", \"--host\", \"localhost\"]\n"
            ),
            0
        );
        assert_eq!(
            infra_line(
                "AIS503",
                "Dockerfile",
                "FROM x\n# CMD vllm serve m --host 0.0.0.0\n"
            ),
            0
        );
        assert_eq!(
            infra_line(
                "AIS503",
                "docs/Dockerfile",
                "FROM x\nCMD vllm serve m --host 0.0.0.0\n"
            ),
            0
        );
        assert_eq!(
            infra_line("AIS503", "README.md", "vllm serve m --host 0.0.0.0\n"),
            0
        );
        assert_eq!(
            infra_line(
                "AIS503",
                "Dockerfile",
                "FROM x\nCMD uvicorn app:app --host 0.0.0.0\n"
            ),
            0
        );
    }

    #[test]
    fn exposed_forms() {
        let exec = "FROM vllm/vllm-openai:v0.6.0\nENTRYPOINT [\"python3\", \"-m\", \"vllm.entrypoints.openai.api_server\", \"--host\", \"0.0.0.0\"]\n";
        assert_eq!(infra_line("AIS503", "Dockerfile", exec), 2);
        let k8s = "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: llm\n          image: ghcr.io/ggml-org/llama.cpp:server\n          args:\n            - --host\n            - \"0.0.0.0\"\n";
        assert_eq!(infra_line("AIS503", "deploy/llm.yaml", k8s), 11);
        let two = format!("{k8s}          env:\n            - name: LLAMA_API_KEY\n              valueFrom:\n                secretKeyRef: {{name: k, key: k}}\n---\nkind: Service\n");
        assert_eq!(infra_line("AIS503", "deploy/llm.yaml", &two), 0);
        let sh = "#!/bin/sh\nexec vllm serve \"$MODEL\" \\\n  --host 0.0.0.0 --port 8000\n";
        assert_eq!(infra_line("AIS503", "scripts/serve.sh", sh), 3);
    }

    #[test]
    fn compose_ports() {
        let c = "services:\n  ollama:\n    image: ollama/ollama:0.3.0\n    ports:\n      - \"11434:11434\"\n  web:\n    image: nginx\n    ports:\n      - \"80:80\"\n";
        assert_eq!(infra_line("AIS503", "docker-compose.yml", c), 5);
        let lo = "services:\n  ollama:\n    image: ollama/ollama:0.3.0\n    ports:\n      - \"127.0.0.1:11434:11434\"\n";
        assert_eq!(infra_line("AIS503", "compose.yaml", lo), 0);
        let keyed = "services:\n  vllm:\n    image: vllm/vllm-openai:v0.6.0\n    environment:\n      - VLLM_API_KEY=${KEY}\n    ports:\n      - 8000:8000\n";
        assert_eq!(infra_line("AIS503", "compose.yaml", keyed), 0);
        let long = "services:\n  tgi:\n    image: ghcr.io/huggingface/text-generation-inference:2.4\n    ports:\n      - target: 80\n        published: 8080\n";
        assert_eq!(infra_line("AIS503", "compose.yaml", long), 6);
        let other = "services:\n  web:\n    image: nginx\n    ports:\n      - \"80:80\"\n";
        assert_eq!(infra_line("AIS503", "compose.yaml", other), 0);
    }

    #[test]
    fn loader_in_gpu_images() {
        let multi = "FROM nvidia/cuda:12.4.1-runtime-ubuntu22.04\nENV PATH=/usr/local/bin:$PATH LD_PRELOAD=/opt/hook.so\n";
        assert_eq!(infra_line("AIS505", "Dockerfile", multi), 2);
        let first = "FROM nvidia/cuda:12.4.1-runtime-ubuntu22.04\nENV LD_PRELOAD=/opt/hook.so\n";
        assert_eq!(
            infra_line("AIS505", "Dockerfile", first),
            0,
            "AIS501 covers this form"
        );
        let tmp = "FROM nvcr.io/nvidia/pytorch:24.05-py3\nENV LD_LIBRARY_PATH=/tmp/libs:/usr/local/cuda/lib64\n";
        assert_eq!(infra_line("AIS505", "Dockerfile", tmp), 2);
        let empty = "FROM nvidia/cuda:12.4.1-base-ubuntu22.04\nENV LD_LIBRARY_PATH=/usr/local/cuda/lib64::/usr/lib\n";
        assert_eq!(infra_line("AIS505", "Dockerfile", empty), 2);
        let rel = "FROM nvidia/cuda:12.4.1-base-ubuntu22.04\nENV LD_LIBRARY_PATH lib:/usr/lib\n";
        assert_eq!(infra_line("AIS505", "Dockerfile", rel), 2);
        let preload =
            "FROM nvidia/cuda:12.4.1-base-ubuntu22.04\nRUN echo /opt/x.so > /etc/ld.so.preload\n";
        assert_eq!(infra_line("AIS505", "Dockerfile", preload), 2);
        let copy = "FROM nvidia/cuda:12.4.1-base-ubuntu22.04\nCOPY ld.so.preload /etc/\n";
        assert_eq!(infra_line("AIS505", "Dockerfile", copy), 2);
    }

    #[test]
    fn loader_clean() {
        let cuda = "FROM nvidia/cuda:12.4.1-runtime-ubuntu22.04\nENV LD_LIBRARY_PATH=/usr/local/cuda/lib64:${LD_LIBRARY_PATH}\nENV LD_LIBRARY_PATH /usr/local/nvidia/lib:/usr/local/nvidia/lib64\nRUN cat /etc/ld.so.preload || true\n";
        assert_eq!(infra_line("AIS505", "Dockerfile", cuda), 0);
        let cpu = "FROM python:3.12\nENV LD_LIBRARY_PATH=/tmp/libs\n";
        assert_eq!(infra_line("AIS505", "Dockerfile", cpu), 0);
        let k8s = "FROM nvidia/cuda:12.4.1\nENV LD_LIBRARY_PATH=/tmp\n";
        assert_eq!(infra_line("AIS505", "deploy/job.yaml", k8s), 0);
    }

    #[test]
    fn toolkit_versions() {
        assert_eq!(toolkit_cves((1, 17, 7)), vec!["CVE-2025-23266"]);
        assert_eq!(
            toolkit_cves((1, 17, 3)),
            vec!["CVE-2025-23266", "CVE-2025-23359"]
        );
        assert_eq!(toolkit_cves((1, 16, 1)).len(), 3);
        assert!(toolkit_cves((1, 17, 8)).is_empty());
        assert!(toolkit_cves((1, 18, 0)).is_empty());
        assert!(toolkit_cves((2, 0, 0)).is_empty());
        let apt = "RUN apt-get install -y nvidia-container-toolkit=1.17.3-1 nvidia-container-toolkit-base=1.17.3-1\n";
        assert_eq!(infra_line("AIS506", "Dockerfile", apt), 1);
        assert!(infra_detail("AIS506", "Dockerfile", apt).contains("CVE-2025-23359"));
        let env = "export NVIDIA_CONTAINER_TOOLKIT_VERSION=1.17.7-1\n";
        assert_eq!(infra_line("AIS506", "scripts/gpu.sh", env), 1);
        let yum = "  - dnf install -y nvidia-container-toolkit-1.16.1-1\n";
        assert_eq!(infra_line("AIS506", "cloud-init.yaml", yum), 1);
        let img = "image: nvcr.io/nvidia/k8s/container-toolkit:v1.17.0-ubuntu20.04\n";
        assert_eq!(infra_line("AIS506", "values.yaml", img), 1);
        let helm = "driver:\n  version: 550.54.15\ntoolkit:\n  enabled: true\n  version: v1.17.5-ubuntu20.04\n";
        assert_eq!(infra_line("AIS506", "gpu-operator/values.yaml", helm), 5);
        let ansible = "nvidia_container_toolkit_version: \"1.17.6\"\n";
        assert_eq!(infra_line("AIS506", "group_vars/gpu.yml", ansible), 1);
    }

    #[test]
    fn toolkit_clean() {
        assert_eq!(
            infra_line(
                "AIS506",
                "Dockerfile",
                "RUN apt-get install -y nvidia-container-toolkit=1.17.8-1\n"
            ),
            0
        );
        assert_eq!(
            infra_line(
                "AIS506",
                "Dockerfile",
                "RUN apt-get install -y nvidia-container-toolkit\n"
            ),
            0
        );
        assert_eq!(
            infra_line("AIS506", "values.yaml", "driver:\n  version: 1.2.3\n"),
            0
        );
        assert_eq!(
            infra_line("AIS506", "README.md", "nvidia-container-toolkit=1.17.3-1\n"),
            0
        );
        assert_eq!(
            infra_line(
                "AIS506",
                "Dockerfile",
                "# nvidia-container-toolkit=1.17.3-1\n"
            ),
            0
        );
        assert_eq!(
            infra_line(
                "AIS506",
                "docs/install.sh",
                "apt-get install nvidia-container-toolkit=1.17.3-1\n"
            ),
            0
        );
    }
}
