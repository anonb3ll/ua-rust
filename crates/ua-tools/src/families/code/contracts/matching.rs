//! Which served route each used path reaches.
//!
//! Decided when a question is asked, over the stored rows of every repository
//! the caller may read.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use ua_store::code_contracts::StoredContract;

use super::paths::{Fit, fits, segments};

/// Most pairs of distinct paths compared for one answer.
const MAX_PAIRS: usize = 20_000_000;

/// A stored row and where the caller finds it.
pub(super) struct Site {
    /// Position of its repository in the answer.
    pub repo: usize,
    /// As the answer shows it.
    pub file: String,
    pub row: StoredContract,
}

/// Why a path a route seems to exist for reaches none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Missing {
    NoRoute,
    OtherMethod,
}

/// A served route and a use of it, or one of them alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Link {
    pub route: Option<usize>,
    pub used: Option<usize>,
    pub exact: bool,
    /// The paths fit from end to end, not one with the end of the other.
    pub whole: bool,
    /// Another route fits as well as this one.
    pub ambiguous: bool,
    pub missing: Option<Missing>,
}

#[derive(Debug, Default)]
pub(super) struct Links {
    pub links: Vec<Link>,
    pub orphans: Vec<Link>,
    /// Routes whose path the code does not spell out.
    pub unread_routes: usize,
    /// Routes without one named segment, such as `/` and `/{id}`: every path
    /// would fit, so none is matched with them.
    pub unnamed_routes: usize,
    /// Paths no route starts like: most are not requests at all.
    pub unowned: usize,
    /// Paths without a method that only begin a route, such as `/api`: a base
    /// or a test of one.
    pub beginnings: usize,
    pub cut: bool,
}

fn named(segment: &str) -> bool {
    segment.replace("{}", "").chars().any(|c| c.is_ascii_alphanumeric())
}

/// The served paths one used path fits, by position.
type Fitting = Vec<(usize, Fit)>;

/// Whether a request with method `used` may reach a route that serves
/// `served`; `Some(true)` when both are known.
fn method_fits(served: Option<&str>, used: Option<&str>) -> Option<bool> {
    let (Some(served), Some(used)) = (served, used) else { return Some(false) };
    let has = |m: &str| served.split(',').any(|s| s == m);
    (has(used) || (used == "HEAD" && has("GET"))).then_some(true)
}

pub(super) fn link(routes: &[Site], uses: &[Site]) -> Links {
    let mut out = Links::default();
    // Distinct served paths, each with the routes that serve it.
    let mut served: Vec<(Vec<&str>, bool, Vec<usize>)> = Vec::new();
    let mut at: HashMap<(&str, bool), usize> = HashMap::new();
    for (i, r) in routes.iter().enumerate() {
        let segs = segments(&r.row.key);
        if r.row.key.is_empty() {
            out.unread_routes += 1;
        } else if !segs.iter().any(|s| named(s)) {
            out.unnamed_routes += 1;
        } else {
            let n = *at.entry((&r.row.key, r.row.partial)).or_insert_with(|| {
                served.push((segs, r.row.partial, Vec::new()));
                served.len() - 1
            });
            served[n].2.push(i);
        }
    }
    let first = |segs: &[&'_ str]| segs.iter().position(|s| named(s));
    let owned: HashSet<&str> = served.iter().filter_map(|(s, ..)| Some(s[first(s)?])).collect();

    let mut fitting: HashMap<(&str, bool, bool), Fitting> = HashMap::new();
    let mut reached = vec![false; routes.len()];
    let mut pairs = 0usize;
    for (u, site) in uses.iter().enumerate() {
        let row = &site.row;
        let key = (row.key.as_str(), row.partial, row.method.is_some());
        let segs = segments(&row.key);
        if let Entry::Vacant(e) = fitting.entry(key) {
            pairs += served.len();
            if pairs > MAX_PAIRS {
                out.cut = true;
                break;
            }
            let found = served
                .iter()
                .enumerate()
                .filter_map(|(n, (s, partial, _))| Some((n, fits((s, *partial), (&segs, key.1), key.2)?)))
                .collect();
            e.insert(found);
        }
        let paths = &fitting[&key];
        // How well each route fits, the path first and then the method.
        let mut found: Vec<(usize, (Fit, bool))> = Vec::new();
        for (n, fit) in paths {
            for r in &served[*n].2 {
                if let Some(known) = method_fits(routes[*r].row.method.as_deref(), row.method.as_deref()) {
                    found.push((*r, (*fit, known)));
                }
            }
        }
        if found.is_empty() {
            let missing = if paths.is_empty() { Missing::NoRoute } else { Missing::OtherMethod };
            let begins =
                |(s, ..): &(Vec<&str>, bool, Vec<usize>)| s.len() > segs.len() && s.starts_with(&segs);
            if missing == Missing::NoRoute && row.method.is_none() && served.iter().any(begins) {
                out.beginnings += 1;
            } else if !row.other_host && first(&segs).is_some_and(|i| owned.contains(segs[i])) {
                out.orphans.push(Link {
                    route: None,
                    used: Some(u),
                    exact: false,
                    whole: false,
                    ambiguous: false,
                    missing: Some(missing),
                });
            } else {
                out.unowned += 1;
            }
            continue;
        }
        // The whole path before its end, the use's own repository before the
        // others, and in each repository the routes that fit best.
        let whole = found.iter().any(|(_, (f, _))| f.whole);
        found.retain(|(_, (f, _))| f.whole == whole);
        if found.iter().any(|(r, _)| routes[*r].repo == site.repo) {
            found.retain(|(r, _)| routes[*r].repo == site.repo);
        }
        let mut best: HashMap<usize, (Fit, bool)> = HashMap::new();
        for (r, score) in &found {
            let b = best.entry(routes[*r].repo).or_insert(*score);
            *b = (*b).max(*score);
        }
        found.retain(|(r, score)| best[&routes[*r].repo] == *score);
        let ambiguous = found.len() > 1;
        for (r, (fit, _)) in found {
            reached[r] = true;
            out.links.push(Link {
                route: Some(r),
                used: Some(u),
                exact: fit.exact,
                whole: fit.whole,
                ambiguous,
                missing: None,
            });
        }
    }
    if !out.cut {
        let alone = served.iter().flat_map(|(.., rs)| rs).copied().filter(|r| !reached[*r]);
        out.orphans.extend(alone.map(|r| Link {
            route: Some(r),
            used: None,
            exact: false,
            whole: false,
            ambiguous: false,
            missing: None,
        }));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(repo: usize, provides: bool, method: &str, key: &str) -> Site {
        let (partial, key) = (key.starts_with('~'), key.trim_start_matches('~'));
        Site {
            repo,
            file: format!("r{repo}/a.rs"),
            row: StoredContract {
                file_path: "a.rs".into(),
                repo: format!("r{repo}"),
                provides,
                method: (method != "-").then(|| method.into()),
                key: key.into(),
                partial,
                other_host: false,
                symbol_name: None,
                line_no: 1,
                in_test: false,
            },
        }
    }

    type Given<'a> = &'a [(usize, &'a str, &'a str)];

    /// `route>use` for each link, with `!` before an ambiguous one.
    fn run(routes: Given, uses: Given) -> (Vec<String>, Links) {
        let sites = |l: Given, p| l.iter().map(|(r, m, k)| site(*r, p, m, k)).collect::<Vec<_>>();
        let out = link(&sites(routes, true), &sites(uses, false));
        let shown = |l: &Link| {
            format!("{}{}>{}", if l.ambiguous { "!" } else { "" }, l.route.unwrap(), l.used.unwrap())
        };
        (out.links.iter().map(shown).collect(), out)
    }

    #[test]
    fn the_nearest_and_most_specific_route_wins() {
        // The use's own repository, whatever others serve.
        let (l, _) = run(&[(0, "GET", "/a/b"), (1, "GET", "/a/b")], &[(1, "GET", "/a/b")]);
        assert_eq!(l, ["1>0"]);
        // Two others: both, and neither is called certain.
        let (l, _) = run(&[(0, "GET", "/a/b"), (1, "GET", "/a/b")], &[(2, "GET", "/a/b")]);
        assert_eq!(l, ["!0>0", "!1>0"]);
        // A spelled-out segment before one that is filled in.
        let (l, _) = run(&[(0, "GET", "/a/{}"), (0, "GET", "/a/next")], &[(1, "GET", "/a/next")]);
        assert_eq!(l, ["1>0"]);
        // A whole path elsewhere before the end of one here.
        let (l, _) = run(&[(1, "GET", "~/b/c"), (0, "GET", "/a/b/c")], &[(1, "GET", "/a/b/c")]);
        assert_eq!(l, ["1>0"]);
        // The method picks between two routes of one path.
        let (l, _) =
            run(&[(0, "GET", "/a/b"), (0, "POST", "/a/b")], &[(1, "POST", "/a/b"), (1, "-", "/a/b")]);
        assert_eq!(l, ["1>0", "!0>1", "!1>1"]);
    }

    #[test]
    fn what_reaches_nothing_and_what_nothing_reaches() {
        let routes =
            [(0, "GET", "/a/b"), (0, "GET", "/a/c"), (0, "-", ""), (0, "GET", "/{*}"), (0, "GET", "/")];
        let uses = [
            (1, "HEAD", "/a/b"),
            (1, "DELETE", "/a/b"),
            (1, "-", "/a/zz"),
            (1, "-", "/text/html"),
            (1, "-", "/a"),
        ];
        let (l, out) = run(&routes, &uses);
        assert_eq!(l, ["0>0"]);
        let orphans: Vec<_> = out.orphans.iter().map(|o| (o.route, o.used, o.missing)).collect();
        assert_eq!(
            orphans,
            [
                (None, Some(1), Some(Missing::OtherMethod)),
                (None, Some(2), Some(Missing::NoRoute)),
                (Some(1), None, None),
            ]
        );
        assert_eq!((out.unread_routes, out.unnamed_routes, out.unowned, out.beginnings), (1, 2, 1, 1));
    }
}
