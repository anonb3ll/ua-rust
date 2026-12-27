//! Route paths as the index keeps them, and which served path a used one fits.
//!
//! A kept path is `/segment/segment`. `{}` stands for a part the code fills
//! in, and a last `{*}` for any number of segments. A host, a query and a
//! fragment are dropped, and a segment that looks like a key is kept as `{}`:
//! webhook addresses carry their secret in the path.

/// Longest path kept, in characters and in segments.
pub(super) const MAX_KEY_CHARS: usize = 256;
const MAX_SEGMENTS: usize = 32;
/// Segments a mount this file does not show may add in front of a path.
const MAX_UNKNOWN_PREFIX: usize = 3;

/// First segments of file-system paths, which are not routes.
const FILE_SYSTEM: &[&str] = &[
    "Applications",
    "Library",
    "Users",
    "Volumes",
    "bin",
    "boot",
    "dev",
    "etc",
    "home",
    "lib",
    "lib64",
    "mnt",
    "opt",
    "private",
    "proc",
    "root",
    "run",
    "sbin",
    "srv",
    "sys",
    "tmp",
    "usr",
    "var",
];

/// Why a string is not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refused {
    NotAPath,
    TooLong,
}

/// A path as a caller wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Used {
    pub key: String,
    /// It followed a base the file does not spell out.
    pub partial: bool,
    /// It followed a literal host other than this machine.
    pub other_host: bool,
}

/// A segment that may be a secret: long and mixed, a long number, or with a
/// known token prefix.
pub(super) fn looks_like_a_key(segment: &str) -> bool {
    let n = segment.chars().count();
    let any = |f: fn(char) -> bool| segment.chars().any(f);
    let (letters, digits) = (any(|c| c.is_ascii_alphabetic()), any(|c| c.is_ascii_digit()));
    let prefixed = ["sk-", "pk-", "ghp_", "gho_", "ghs_", "github_pat_", "xox", "AKIA", "AIza", "eyJ"]
        .iter()
        .any(|p| segment.starts_with(p));
    // Random letters change case far more often than words in camel case do.
    let humps =
        segment.as_bytes().windows(2).filter(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase());
    (n >= 20 && letters && digits)
        || (n >= 12 && digits && !letters)
        || (n >= 20
            && any(|c| c.is_ascii_uppercase())
            && any(|c| c.is_ascii_lowercase())
            && humps.count() * 5 >= n)
        || (n >= 20 && letters && !any(|c| c.is_ascii_lowercase()))
        || (n >= 8 && prefixed)
}

/// Replace each `{...}` of `raw`, however nested. `None` when one is not closed.
fn placeholders(raw: &str, served: bool) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut inner = String::new();
    let mut depth = 0usize;
    for c in raw.chars() {
        match c {
            '{' => {
                depth += 1;
                if depth == 1 {
                    inner.clear();
                }
            }
            '}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    let rest = inner.starts_with('*') || inner.ends_with("...") || inner.ends_with(":path");
                    out.push_str(match inner.as_str() {
                        "$" if served => "{$}",
                        _ if served && rest => "{*}",
                        _ => "{}",
                    });
                }
            }
            _ if depth > 0 => inner.push(c),
            _ => out.push(c),
        }
    }
    (depth == 0).then_some(out)
}

fn segment(text: &str) -> Result<String, Refused> {
    if looks_like_a_key(text) {
        return Ok("{}".into());
    }
    let literal = text.replace("{}", "");
    if literal.contains(['{', '}'])
        || !literal.chars().all(|c| c.is_ascii_alphanumeric() || "-_.~%:@+,=".contains(c))
    {
        return Err(Refused::NotAPath);
    }
    Ok(text.to_string())
}

fn join(segments: Vec<String>) -> Result<String, Refused> {
    let key = format!("/{}", segments.join("/"));
    if segments.len() > MAX_SEGMENTS || key.chars().count() > MAX_KEY_CHARS {
        return Err(Refused::TooLong);
    }
    Ok(key)
}

/// The path a server registers, in any of the spellings routers use:
/// `{id}`, `{id:path}`, `{*rest}`, `<int:id>`, `:id` and `*`.
pub(super) fn served(raw: &str) -> Result<String, Refused> {
    let raw = raw.replace('<', "{").replace('>', "}").replace("{path:", "{*");
    let text = placeholders(&raw, true).ok_or(Refused::NotAPath)?;
    if !text.is_empty() && !text.starts_with('/') {
        return Err(Refused::NotAPath);
    }
    let mut out = Vec::new();
    for s in text.split('/').map(|s| s.trim_end_matches('?')).filter(|s| !s.is_empty() && *s != "{$}") {
        if s.starts_with('*') || s == "{*}" {
            out.push("{*}".to_string());
            break;
        }
        out.push(if s.starts_with(':') { "{}".into() } else { segment(s)? });
    }
    join(out)
}

/// The path of a string a program may call, or why it is none.
pub(super) fn used(raw: &str) -> Result<Used, Refused> {
    let not = Err(Refused::NotAPath);
    let Some(text) = placeholders(raw, false) else { return not };
    let (mut partial, mut other_host) = (false, false);
    let path = if text.starts_with('/') {
        text.as_str()
    } else if let Some((scheme, rest)) = text.split_once("://") {
        if !matches!(scheme, "http" | "https" | "ws" | "wss" | "{}") {
            return not;
        }
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let host = rest[..end].rsplit('@').next().unwrap_or("");
        let name = host
            .strip_prefix('[')
            .map_or_else(|| host.split(':').next().unwrap_or(""), |v6| v6.split(']').next().unwrap_or(""));
        other_host = !(name.contains("{}") || matches!(name, "localhost" | "127.0.0.1" | "0.0.0.0" | "::1"));
        &rest[end..]
    } else {
        // `{base}/x` and `{host}:{port}/x`.
        let Some(at) = text.find('/') else { return not };
        let base = &text[..at];
        if !base.contains("{}") || !base.replace("{}", "").chars().all(|c| c == ':' || c.is_ascii_digit()) {
            return not;
        }
        partial = true;
        &text[at..]
    };
    let path = path.split(['?', '#', ';']).next().unwrap_or("");
    if path.starts_with("//") {
        return not;
    }
    let mut out = Vec::new();
    for s in path.split('/').filter(|s| !s.is_empty()) {
        out.push(segment(s)?);
    }
    let named = |s: &String| s.replace("{}", "").chars().any(|c| c.is_ascii_alphanumeric());
    if !out.iter().any(named) || FILE_SYSTEM.contains(&out[0].as_str()) || out.iter().any(|s| s == "..") {
        return not;
    }
    Ok(Used { key: join(out)?, partial, other_host })
}

/// The segments of a kept path.
pub(super) fn segments(key: &str) -> Vec<&str> {
    key.split('/').filter(|s| !s.is_empty()).collect()
}

/// How well a used path fits a served one; the greater, the better.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Fit {
    /// The whole paths were compared, not one with the end of the other.
    pub whole: bool,
    /// Every segment is the same on both sides.
    pub exact: bool,
    /// Segments that agree by name.
    pub named: usize,
}

fn whole(served: &[&str], used: &[&str]) -> Option<Fit> {
    let mut fit = Fit { whole: true, exact: true, named: 0 };
    for (i, s) in served.iter().enumerate() {
        if *s == "{*}" {
            fit.exact &= matches!(used[i.min(used.len())..], ["{}"] | ["{*}"]);
            return Some(fit);
        }
        let u = used.get(i)?;
        if s == u {
            fit.named += usize::from(*s != "{}");
        } else if let Some((before, after)) = s.split_once("{}") {
            let fits = u.len() >= before.len() + after.len() && u.starts_with(before) && u.ends_with(after);
            if !fits {
                return None;
            }
            fit.exact = false;
        } else if i + 1 == used.len() && u.strip_suffix("{}") == Some(s) {
            // `/api/runs{query}`: what follows a name is mostly a query.
            fit.named += 1;
            fit.exact = false;
        } else {
            // A part the caller fills in is no evidence for a route that
            // spells it out.
            return None;
        }
    }
    (served.len() == used.len()).then_some(fit)
}

/// Whether a request for `used` may reach `served`. When something in front of
/// one is not known, it may also be the end of the other. `client` says that
/// the path is an argument of a call that names a method.
pub(super) fn fits(
    (served, served_partial): (&[&str], bool),
    (used, used_partial): (&[&str], bool),
    client: bool,
) -> Option<Fit> {
    if let Some(mut fit) = whole(served, used) {
        fit.exact &= !used_partial || client || fit.named >= 2;
        return Some(fit);
    }
    let ends = |long: usize, short: usize| long > short && long - short <= MAX_UNKNOWN_PREFIX;
    let wild = served.last() == Some(&"{*}");
    let fit = if served_partial && !wild && ends(used.len(), served.len()) {
        whole(served, &used[used.len() - served.len()..])
    } else if used_partial && !wild && ends(served.len(), used.len()) && (client || used.len() > 1) {
        whole(&served[served.len() - used.len()..], used)
    } else {
        None
    }?;
    (fit.named > 0).then_some(Fit { whole: false, exact: false, ..fit })
}

/// The kept form of a route someone asks about, however they write it.
pub(super) fn asked(raw: &str) -> Option<String> {
    if raw.starts_with('/') {
        return served(raw.split(['?', '#']).next().unwrap_or(raw)).ok();
    }
    used(raw).ok().map(|u| u.key)
}

/// `key` is what `asked` names: the same route, one below it, or one that fits
/// it.
pub(super) fn same_or_below(asked: &str, key: &str) -> bool {
    let (a, k) = (segments(asked), segments(key));
    !key.is_empty() && (asked == key || whole(&a, &k).is_some() || whole(&k, &a).is_some_and(|f| f.named > 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn served_paths_in_every_spelling() {
        for (raw, want) in [
            ("/api/tasks/{id}", "/api/tasks/{}"),
            ("/api/tasks/:id/", "/api/tasks/{}"),
            ("/api/tasks/<int:id>", "/api/tasks/{}"),
            ("/files/{*rest}", "/files/{*}"),
            ("/files/{name:path}", "/files/{*}"),
            ("/files/<path:name>", "/files/{*}"),
            ("/files/{rest...}", "/files/{*}"),
            ("/static/*", "/static/{*}"),
            ("/exact/{$}", "/exact"),
            ("/", "/"),
            ("", "/"),
        ] {
            assert_eq!(served(raw).as_deref(), Ok(want), "{raw}");
        }
        assert_eq!(served("tasks"), Err(Refused::NotAPath));
        assert_eq!(served("/a/{id"), Err(Refused::NotAPath));
    }

    #[test]
    fn used_paths_lose_host_query_and_base() {
        let ok = |raw: &str| used(raw).map(|u| (u.key, u.partial, u.other_host)).unwrap();
        assert_eq!(ok("/api/tasks?limit={n}#top"), ("/api/tasks".into(), false, false));
        assert_eq!(ok("{base}/api/tasks/{id:?}"), ("/api/tasks/{}".into(), true, false));
        assert_eq!(ok("{host}:{port}/api/tasks"), ("/api/tasks".into(), true, false));
        assert_eq!(ok("http://127.0.0.1:{port}/readyz"), ("/readyz".into(), false, false));
        assert_eq!(ok("https://user:pw@example.com/api/x"), ("/api/x".into(), false, true));
        for raw in [
            "/",
            "//cdn/x",
            "/tmp/x",
            "/usr/bin/env",
            "text/html",
            "{}{}",
            "{a}/{b}",
            "/a b/c",
            "/^x$/",
            "file:///x/y",
            "https://example.com",
            "/../x",
            "/a/{",
        ] {
            assert_eq!(used(raw), Err(Refused::NotAPath), "{raw}");
        }
        assert_eq!(used(&format!("/{}", "abc/".repeat(90))), Err(Refused::TooLong));
        assert_eq!(used(&format!("/{}", "a-".repeat(200))), Err(Refused::TooLong));
    }

    #[test]
    fn a_segment_that_looks_like_a_key_is_not_kept() {
        for key in [
            "8f14e45fceea167a5a36dedd4bea2543",
            "XyZabCdeFghIjkLmnOpqRstU",
            "QWERTYUIOPASDFGHJKLZXCVB",
            "123456789:AAexampleexampleexample",
            "00000000-0000-4000-8000-00000000abcd",
            "ghp_short1",
            "123456789012",
        ] {
            let u = used(&format!("https://hooks.example.com/services/{key}/send?token={key}")).unwrap();
            assert_eq!(u.key, "/services/{}/send", "{key}");
            assert_eq!(served(&format!("/hooks/{key}")).as_deref(), Ok("/hooks/{}"), "{key}");
        }
        for word in ["oauth-protected-resource", "approval-pass", "v1", "listOrganizationMembers"] {
            assert!(!looks_like_a_key(word), "{word}");
        }
    }

    #[test]
    fn what_fits() {
        let fit = |s: &str, sp: bool, u: &str, up: bool| {
            fits((&segments(s), sp), (&segments(u), up), false).map(|f| (f.whole, f.exact))
        };
        assert_eq!(fit("/api/tasks/{}", false, "/api/tasks/{}", false), Some((true, true)));
        assert_eq!(fit("/api/tasks/{}", false, "/api/tasks/42", false), Some((true, false)));
        assert_eq!(fit("/api/tasks/next", false, "/api/tasks/{}", false), None);
        assert_eq!(fit("/api/tasks", false, "/api/tasks/42", false), None);
        assert_eq!(fit("/api/tasks", false, "/api/tasks{}", false), Some((true, false)));
        assert_eq!(fit("/api/tasks/x", false, "/api/tasks{}/x", false), None);
        assert_eq!(fit("/files/{*}", false, "/files/a/b", false), Some((true, false)));
        assert_eq!(fit("/x/{}.json", false, "/x/report.json", false), Some((true, false)));
        // The end of the other, only where the front is unknown.
        assert_eq!(fit("/tasks/{}", true, "/api/tasks/{}", false), Some((false, false)));
        assert_eq!(fit("/tasks/{}", false, "/api/tasks/{}", false), None);
        assert_eq!(fit("/{}", true, "/api/tasks", false), None);
        assert_eq!(fit("/api/tasks/{}", false, "/tasks/{}", true), Some((false, false)));
        assert_eq!(fit("/api/tasks", false, "/tasks", true), None);
        let client = fits((&["api", "tasks"], false), (&["tasks"], true), true);
        assert_eq!(client.map(|f| f.whole), Some(false));
        assert_eq!(fit("/login", false, "/login", true), Some((true, false)));
    }
}
