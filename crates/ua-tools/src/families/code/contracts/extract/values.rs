//! What a file writes as the value of an environment name: what it sets, what
//! a read falls back to and what a read is compared with. Such a string may be
//! a secret, so it is never read as a path.
//!
//! This errs on the side of leaving a route out.

use tree_sitter::Node;

use super::{File, args, callee, is_call, is_string, parts};
use crate::families::code::calls::children;
use crate::families::code::lang::Lang;

/// Nodes followed from an expression to the environment read inside it.
const MAX_STEPS: usize = 64;

/// Methods whose arguments stand in for a value that is not there.
const FALLBACKS: &[&str] = &["unwrap_or", "unwrap_or_else", "or", "or_else", "map_or", "map_or_else"];
/// Functions that return the first of their arguments that is there.
const FIRST_OF: &[&str] = &["Or", "coalesce", "Coalesce", "defaultTo"];

/// Kinds of node [`File::values`] looks at.
pub(super) fn may_hold_a_value(kind: &str) -> bool {
    matches!(
        kind,
        "let_declaration"
            | "augmented_assignment"
            | "assignment_expression"
            | "augmented_assignment_expression"
            | "assignment_statement"
            | "var_spec"
            | "keyword_argument"
            | "default_parameter"
            | "typed_default_parameter"
            | "pair"
            | "keyed_element"
            | "field_initializer"
            | "binary_expression"
            | "boolean_operator"
            | "comparison_operator"
            | "ternary_expression"
            | "conditional_expression"
            | "if_expression"
            | "match_expression"
            | "object"
            | "dictionary"
            | "macro_invocation"
            | "token_tree"
    )
}

/// Whether one word of an identifier says environment: `env`, `getEnvOr`,
/// `LookupEnv`, `os_environ`, but not `environment` or `envelope`.
fn says_env(name: &str) -> bool {
    let mut words = vec![String::new()];
    let mut lower = false;
    for c in name.chars() {
        if !c.is_ascii_alphanumeric() || (c.is_ascii_uppercase() && lower) {
            words.push(String::new());
        }
        lower = c.is_ascii_lowercase();
        if c.is_ascii_alphanumeric()
            && let Some(word) = words.last_mut()
        {
            word.push(c.to_ascii_lowercase());
        }
    }
    words.iter().any(|w| {
        matches!(w.as_str(), "env" | "envs" | "environ" | "getenv" | "getenvb" | "setenv" | "putenv")
    })
}

/// The part of a wrapper that carries its value.
fn unwrapped(n: Node) -> Option<Node> {
    match n.kind() {
        "parenthesized_expression"
        | "as_expression"
        | "satisfies_expression"
        | "non_null_expression"
        | "await_expression"
        | "await"
        | "try_expression"
        | "unary_expression"
        | "not_operator"
        | "expression_list"
        | "else_clause" => n.named_child(0),
        "reference_expression" => n.child_by_field_name("value"),
        "block" => children(n).pop(),
        _ => None,
    }
}

fn sides<'t>(n: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    Some((n.child_by_field_name("left")?, n.child_by_field_name("right")?))
}

/// The object of `object.name` and `object[name]`.
fn object(n: Node) -> Option<Node> {
    match n.kind() {
        "subscript" | "subscript_expression" | "index_expression" => n
            .child_by_field_name("value")
            .or_else(|| n.child_by_field_name("object"))
            .or_else(|| n.child_by_field_name("operand")),
        _ => parts(n).0,
    }
}

/// What a node binds, and to what.
fn bindings<'t>(n: Node<'t>) -> Vec<(Node<'t>, Node<'t>)> {
    let pair = |a: &str, b: &str| n.child_by_field_name(a).zip(n.child_by_field_name(b));
    let lists = |a: &str, b: &str| -> Vec<(Node<'t>, Node<'t>)> {
        let Some((to, from)) = pair(a, b) else { return Vec::new() };
        let all = |l: Node<'t>| if l.kind() == "expression_list" { children(l) } else { vec![l] };
        all(to).into_iter().zip(all(from)).collect()
    };
    match n.kind() {
        "let_declaration" => pair("pattern", "value").into_iter().collect(),
        "const_item"
        | "static_item"
        | "variable_declarator"
        | "keyword_argument"
        | "default_parameter"
        | "typed_default_parameter" => pair("name", "value").into_iter().collect(),
        "const_spec" | "var_spec" => lists("name", "value"),
        "pair" => pair("key", "value").into_iter().collect(),
        "field_initializer" => pair("field", "value").or_else(|| pair("name", "value")).into_iter().collect(),
        "keyed_element" => n.named_child(0).zip(n.named_child(1)).into_iter().collect(),
        "assignment"
        | "augmented_assignment"
        | "assignment_expression"
        | "augmented_assignment_expression"
        | "assignment_statement"
        | "short_var_declaration" => lists("left", "right"),
        _ => Vec::new(),
    }
}

impl<'t> File<'_, 't> {
    /// Mark every value, before any path is read.
    pub(super) fn values(&mut self, nodes: &[Node<'t>]) {
        for (to, from) in nodes.iter().flat_map(|n| bindings(*n)) {
            if to.kind() == "identifier" && self.reads(from) {
                self.from_env.insert(self.text(to).to_string());
            }
        }
        for n in nodes {
            self.values_at(*n);
        }
    }

    /// `n` and all below it are part of a value. A constant named there is one
    /// too, wherever it is written.
    fn value(&mut self, n: Node<'t>) {
        let mut left = vec![n];
        while let Some(n) = left.pop() {
            if !self.values.insert(n.id()) {
                continue;
            }
            if n.kind() == "identifier"
                && let Some(bound) = self.constants.get_mut(self.src.get(n.byte_range()).unwrap_or(""))
                && let Some((_, node)) = bound.take_if(|(text, _)| text.contains('/'))
            {
                self.values.insert(node);
            }
            left.extend(children(n));
        }
    }

    /// Whether `n` is an environment, or a name or member that says so.
    fn is_env(&self, n: Node<'t>) -> bool {
        let name = match n.kind() {
            "string" | "property_identifier" | "field_identifier" => Some(n),
            "literal_element" => n.named_child(0),
            _ => parts(n).1,
        };
        name.is_some_and(|n| says_env(self.text(n)))
    }

    /// A call that reads or sets the environment.
    fn is_env_call(&self, call: Node<'t>) -> bool {
        says_env(self.called(call)) || callee(call).and_then(object).is_some_and(|o| self.is_env(o))
    }

    fn is_env_macro(&self, n: Node<'t>) -> bool {
        n.kind() == "macro_invocation" && n.child_by_field_name("macro").is_some_and(|m| self.is_env(m))
    }

    /// Whether `n` gives what an environment name holds.
    fn reads(&self, n: Node<'t>) -> bool {
        let mut steps = MAX_STEPS;
        self.reads_within(n, &mut steps)
    }

    fn reads_within(&self, mut n: Node<'t>, steps: &mut usize) -> bool {
        while *steps > 0 {
            *steps -= 1;
            let next = match n.kind() {
                "identifier" => return self.from_env.contains(self.text(n)),
                "macro_invocation" => return self.is_env_macro(n),
                "binary_expression" | "boolean_operator" => {
                    let operator = n.child_by_field_name("operator").map_or("", |o| self.text(o));
                    if !matches!(operator, "??" | "||" | "or" | "&&" | "and") {
                        return false;
                    }
                    let Some((left, right)) = sides(n) else { return false };
                    if self.reads_within(right, steps) {
                        return true;
                    }
                    Some(left)
                }
                kind if is_call(kind) => {
                    // `Command::env(name, value)` gives a command.
                    let builder = self.lang == Lang::Rust && self.called(n) == "env";
                    if !builder && self.is_env_call(n) {
                        return true;
                    }
                    callee(n).and_then(object)
                }
                _ => match object(n) {
                    Some(o) if self.is_env(o) => return true,
                    Some(o) => Some(o),
                    None => unwrapped(n),
                },
            };
            let Some(next) = next else { return false };
            n = next;
        }
        false
    }

    /// Whether a condition looks at what an environment name holds.
    fn asks(&self, mut n: Node<'t>) -> bool {
        for _ in 0..MAX_STEPS {
            if self.reads(n) {
                return true;
            }
            match n.kind() {
                "binary_expression" | "boolean_operator" => {
                    return sides(n).is_some_and(|(l, r)| self.reads(l) || self.reads(r));
                }
                "comparison_operator" => return children(n).into_iter().any(|c| self.reads(c)),
                "let_condition" => return n.child_by_field_name("value").is_some_and(|v| self.reads(v)),
                _ => {}
            }
            let Some(next) = unwrapped(n) else { return false };
            n = next;
        }
        false
    }

    /// Mark `n` when it is a string and nothing more, `"x".into()` included.
    fn plain_value(&mut self, n: Node<'t>) {
        let mut at = n;
        for _ in 0..MAX_STEPS {
            if is_string(at.kind()) || at.kind() == "identifier" {
                return self.value(n);
            }
            let next = if is_call(at.kind()) {
                let given = args(at);
                let made =
                    matches!(self.called(at), "from" | "new" | "str" | "String" | "Path" | "URL" | "Some");
                if made && given.len() == 1 { Some(given[0]) } else { callee(at).and_then(object) }
            } else {
                unwrapped(at)
            };
            let Some(next) = next else { return };
            at = next;
        }
    }

    fn values_at(&mut self, n: Node<'t>) {
        for (to, from) in bindings(n) {
            // `os.environ[name] = value`, `env={name: value}`
            if self.is_env(to) || object(to).is_some_and(|o| self.is_env(o)) {
                self.value(from);
            } else if to.kind() == "identifier" && self.from_env.contains(self.text(to)) {
                self.plain_value(from);
            } else if to.kind() == "object_pattern" && self.is_env(from) {
                self.value(to);
            }
        }
        match n.kind() {
            kind if is_call(kind) => self.values_of_call(n),
            "binary_expression" | "boolean_operator" => {
                let operator = n.child_by_field_name("operator").map_or("", |o| self.text(o));
                let Some((left, right)) = sides(n) else { return };
                let compared = matches!(operator, "==" | "===" | "!=" | "!==");
                if (compared || matches!(operator, "??" | "||" | "or")) && self.reads(left) {
                    self.value(right);
                } else if compared && self.reads(right) {
                    self.value(left);
                }
            }
            "comparison_operator" => {
                let all = children(n);
                if all.iter().any(|c| self.reads(*c)) {
                    all.into_iter().for_each(|c| self.value(c));
                }
            }
            "ternary_expression" | "if_expression" => {
                let part = |f: &str| n.child_by_field_name(f);
                if part("condition").is_some_and(|c| self.asks(c)) {
                    let branches = [part("consequence"), part("alternative")];
                    branches.into_iter().flatten().for_each(|b| self.plain_value(b));
                }
            }
            // `body if condition else alternative`
            "conditional_expression" => {
                if let [body, condition, alternative] = children(n)[..]
                    && self.asks(condition)
                {
                    self.plain_value(body);
                    self.plain_value(alternative);
                }
            }
            "match_expression" if n.child_by_field_name("value").is_some_and(|v| self.reads(v)) => {
                for arm in n.child_by_field_name("body").map(children).unwrap_or_default() {
                    if let Some(value) = arm.child_by_field_name("value") {
                        self.plain_value(value);
                    }
                }
            }
            // `{ ...process.env, NAME: value }`
            "object" | "dictionary" => {
                let spread = |c: &Node<'t>| {
                    matches!(c.kind(), "spread_element" | "dictionary_splat")
                        && c.named_child(0).is_some_and(|of| self.is_env(of))
                };
                if children(n).iter().any(spread) {
                    self.value(n);
                }
            }
            "macro_invocation" if self.is_env_macro(n) => self.value(n),
            // Inside a macro there are only tokens: what follows `env` may be
            // its value.
            "token_tree" => {
                let all = children(n);
                let env = all.iter().position(|c| c.kind() == "identifier" && self.is_env(*c));
                if let Some(at) = env {
                    all.into_iter().skip(at + 1).for_each(|c| self.value(c));
                }
            }
            "attribute_item" => {
                let tokens = n.named_child(0).map(children).unwrap_or_default();
                for tree in tokens.into_iter().filter(|t| t.kind() == "token_tree") {
                    if children(tree).iter().any(|c| c.kind() == "identifier" && self.text(*c) == "env") {
                        self.value(tree);
                    }
                }
            }
            _ => {}
        }
    }

    fn values_of_call(&mut self, call: Node<'t>) {
        let Some(given) = call.child_by_field_name("arguments") else { return };
        if self.is_env_call(call) {
            return self.value(given);
        }
        let (name, all) = (self.called(call), children(given));
        // `Object.assign(process.env, {..})`, `dict(os.environ, NAME=value)`
        if all.iter().any(|a| matches!(self.text(*a), "process.env" | "os.environ")) {
            for a in all.iter().filter(|a| matches!(a.kind(), "object" | "dictionary" | "keyword_argument")) {
                self.value(*a);
            }
        }
        if FALLBACKS.contains(&name) && callee(call).and_then(object).is_some_and(|o| self.reads(o)) {
            // `map_or(fallback, f)`: `f` is given the value and is none itself.
            let count = if name.starts_with("map") { 1 } else { all.len() };
            all.into_iter().take(count).for_each(|a| self.value(a));
        } else if FIRST_OF.contains(&name) && all.iter().any(|a| self.reads(*a)) {
            self.value(given);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::says_env;

    #[test]
    fn names_that_say_environment() {
        for yes in
            ["env", "getenv", "Getenv", "LookupEnv", "getEnvOr", "env_or", "APP_ENV", "environ", "'env'"]
        {
            assert!(says_env(yes), "{yes}");
        }
        for no in ["environment", "fetchEnvironments", "envelope", "seven", "inventory", ""] {
            assert!(!says_env(no), "{no}");
        }
    }
}
