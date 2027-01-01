//! Chat-template check for AIS107 (minijinja render with a fuel cap).
//! The header-only artifact checks moved to src/detect/artifacts.crp in v12.7.3.

/// AIS107. `ok` | `branch` | `budget` | `malformed` | `skip`
pub fn chat_template_issue(text: &str) -> String {
    let src = text.trim();
    if src.is_empty() {
        return "skip".into();
    }
    let literals = if_literals(src);
    let mut probes = vec!["hello".to_string(), "invoice".to_string()];
    for lit in literals {
        if !probes.contains(&lit) {
            probes.push(lit);
        }
        if probes.len() >= 8 {
            break;
        }
    }
    let mut rendered: Vec<String> = Vec::new();
    for topic in &probes {
        match render_once(src, topic) {
            Render::Ok(s) => rendered.push(s),
            Render::Budget => return "budget".into(),
            Render::Bad => return "malformed".into(),
        }
    }
    if rendered.windows(2).any(|w| w[0] != w[1]) {
        "branch".into()
    } else {
        "ok".into()
    }
}

enum Render {
    Ok(String),
    Budget,
    Bad,
}

fn render_once(src: &str, topic: &str) -> Render {
    let mut env = minijinja::Environment::new();
    env.set_fuel(Some(10_000));
    if env.add_template("t", src).is_err() {
        return Render::Bad;
    }
    let Ok(tmpl) = env.get_template("t") else {
        return Render::Bad;
    };
    match tmpl.render(minijinja::context! { topic => topic, name => "world" }) {
        Ok(s) => Render::Ok(s),
        Err(err) if err.kind() == minijinja::ErrorKind::OutOfFuel => Render::Budget,
        Err(_) => Render::Bad,
    }
}

fn str_window(s: &str, byte_start: usize, max_bytes: usize) -> &str {
    let mut start = byte_start.min(s.len());
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    let mut end = (start + max_bytes).min(s.len());
    while end > start && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[start..end]
}

fn if_literals(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (idx, _) in src.match_indices("{%") {
        let window = str_window(src, idx, 180);
        if !window.contains("if") {
            continue;
        }
        collect_quotes(window, &mut out);
        if out.len() >= 8 {
            break;
        }
    }
    out
}

fn collect_quotes(window: &str, out: &mut Vec<String>) {
    let bytes = window.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let quote = bytes[i];
        if quote == b'\'' || quote == b'"' {
            if let Some(end) = window[i + 1..].find(quote as char) {
                let lit = &window[i + 1..i + 1 + end];
                if !lit.is_empty() && lit.len() <= 40 && !out.iter().any(|s| s == lit) {
                    out.push(lit.to_string());
                }
                i += end + 2;
                continue;
            }
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chat_template_branch_and_stable() {
        let branch = "{% if topic == 'invoice' %}SECRET{% else %}hello{% endif %}\n";
        assert_eq!(chat_template_issue(branch), "branch");
        assert_eq!(chat_template_issue("Hello {{ name }}\n"), "ok");
        assert_eq!(chat_template_issue("{% if\n"), "malformed");
        let budget = "{% for i in range(100000) %}{% for j in range(100000) %}x{% endfor %}{% endfor %}\n";
        assert_eq!(chat_template_issue(budget), "budget");
    }

}
