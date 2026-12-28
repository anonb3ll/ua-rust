use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::path::Path;

fn label(s: &str) -> bool {
    (1..=80).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn positive(s: &str) -> bool {
    s.parse::<u64>().is_ok_and(|n| n > 0 && n.to_string() == s)
}

fn valid(key: &str, head: &str, run: &str, attempt: &str, fence: &str) -> bool {
    label(key)
        && !key.bytes().any(|b| b.is_ascii_uppercase())
        && matches!(head.len(), 40 | 64)
        && head.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        && label(run)
        && positive(attempt)
        && positive(fence)
}

pub fn execute(args: &[&str]) -> io::Result<String> {
    match *args {
        ["init", dir] => {
            let root = Path::new(dir);
            fs::create_dir(root)?;
            fs::create_dir(root.join("calls"))?;
            fs::create_dir(root.join("effects"))?;
            Ok(String::new())
        }
        ["apply", dir, key, head, run, attempt, fence] if valid(key, head, run, attempt, fence) => {
            apply(Path::new(dir), key, head, run, attempt, fence)
        }
        ["report", dir] => report(Path::new(dir)),
        _ => Err(io::Error::new(
            ErrorKind::InvalidInput,
            "expected init DIR | apply DIR KEY HEAD RUN ATTEMPT FENCE | report DIR",
        )),
    }
}

// Each valid invocation gets its own file, including conflicts and retries.
// The effect is the creation of a link to one complete call record. Racing
// writers cannot replace the winner. No worker lock survives a lost reply.
fn apply(root: &Path, key: &str, head: &str, run: &str, attempt: &str, fence: &str) -> io::Result<String> {
    let calls = root.join("calls");
    let mut id = 1_u64;
    let (path, mut file) = loop {
        let path = calls.join(id.to_string());
        match File::create_new(&path) {
            Ok(file) => break (path, file),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => id += 1,
            Err(e) => return Err(e),
        }
    };
    let receipt = format!("{id} {key} {head} {run} {attempt} {fence}\n");
    file.write_all(receipt.as_bytes())?;
    file.sync_all()?;
    drop(file);

    let effect = root.join("effects").join(format!("key-{key}"));
    match fs::hard_link(path, &effect) {
        Ok(()) => Ok(receipt),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            let winner = fs::read_to_string(effect)?;
            // Only the logical intent and revision must stay fixed across a resume.
            let (_, recorded_key, recorded_head) = parse(&winner)?;
            if recorded_key != key || recorded_head != head {
                return Err(io::Error::new(ErrorKind::InvalidInput, "key already bound to another revision"));
            }
            Ok(winner)
        }
        Err(e) => Err(e),
    }
}

fn parse(row: &str) -> io::Result<(u64, &str, &str)> {
    let fields: Vec<_> = row.strip_suffix('\n').unwrap_or("").split(' ').collect();
    match fields[..] {
        [id, key, head, run, attempt, fence] if positive(id) && valid(key, head, run, attempt, fence) => {
            Ok((id.parse().unwrap(), key, head))
        }
        _ => Err(io::Error::new(ErrorKind::InvalidData, "invalid target record")),
    }
}

// Read after all callers stop. A torn record or an orphaned effect makes the drill inconclusive.
fn report(root: &Path) -> io::Result<String> {
    let mut calls = std::collections::BTreeMap::new();
    for entry in fs::read_dir(root.join("calls"))? {
        let entry = entry?;
        let row = fs::read_to_string(entry.path())?;
        let (id, _, _) = parse(&row)?;
        if entry.file_name() != id.to_string().as_str() {
            return Err(io::Error::new(ErrorKind::InvalidData, "wrong call number"));
        }
        calls.insert(id, row);
    }
    let mut effects = Vec::new();
    for entry in fs::read_dir(root.join("effects"))? {
        let entry = entry?;
        let row = fs::read_to_string(entry.path())?;
        let (id, key, _) = parse(&row)?;
        if entry.file_name() != format!("key-{key}").as_str() || calls.get(&id) != Some(&row) {
            return Err(io::Error::new(ErrorKind::InvalidData, "effect without matching call"));
        }
        effects.push(row);
    }
    effects.sort();
    let mut out = format!("calls={} effects={}\n", calls.len(), effects.len());
    for row in calls.values() {
        out.push_str(&format!("call {row}"));
    }
    for row in effects {
        out.push_str(&format!("effect {row}"));
    }
    Ok(out)
}
