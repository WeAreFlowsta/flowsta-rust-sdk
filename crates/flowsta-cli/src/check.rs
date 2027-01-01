//! `flowsta secret check`: what is about to be committed, or the files
//! named, handed to the Vault to look for the team's real secrets in.
//!
//! The Vault runs on this computer, and the text goes nowhere else. It
//! answers with a secret's name and a line, never a value.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// How much text one ask to the Vault holds (it takes 8 MB, as base64).
pub const BATCH: usize = 4 * 1024 * 1024;
/// How many pieces one ask holds.
pub const BATCH_PIECES: usize = 2000;
/// A long file goes in parts that overlap by more than the longest value
/// (64 KB) is in base64, so that none is cut in two.
const OVERLAP: usize = 128 * 1024;
/// A file longer than this is not read, and that is said.
const FILE_MOST: u64 = 512 * 1024 * 1024;
/// Folders that are never looked through where git does not say what goes out.
const LEFT_OUT: [&str; 3] = [".git", "node_modules", "target"];

/// One text to look through: its name for the person, and where it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Text {
    pub name: String,
    from: Place,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Place {
    File(PathBuf),
    /// What git holds to be committed, which can differ from the file.
    Staged { repository: PathBuf, blob: String },
}

impl Text {
    /// None when it could not be read.
    pub fn read(&self) -> Option<Vec<u8>> {
        match &self.from {
            Place::File(path) => {
                let about = std::fs::metadata(path).ok()?;
                (about.is_file() && about.len() <= FILE_MOST).then(|| std::fs::read(path).ok()).flatten()
            }
            Place::Staged { repository, blob } => git(repository, &["cat-file", "blob", blob]).ok(),
        }
    }
}

/// What git prints for a command, in a folder.
fn git(folder: &Path, words: &[&str]) -> Result<Vec<u8>, String> {
    let ran = Command::new("git").arg("-C").arg(folder).args(words).output().map_err(|e| format!("git could not be started: {e}"))?;
    if ran.status.success() {
        return Ok(ran.stdout);
    }
    Err(String::from_utf8_lossy(&ran.stderr).trim().to_string())
}

#[cfg(unix)]
fn path_of(bytes: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn path_of(bytes: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
}

/// A name as it is printed: nothing in it moves the cursor or hides text.
fn shown(name: &str) -> String {
    name.chars().map(|c| if c.is_control() || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}') { '\u{FFFD}' } else { c }).collect()
}

/// What is staged in the repository `folder` is in: each file that is new
/// or changed, as it would be committed.
pub fn staged(folder: &Path) -> Result<Vec<Text>, String> {
    let raw = git(folder, &["diff", "--cached", "--raw", "-z", "--no-abbrev", "--no-renames", "--no-ext-diff", "--diff-filter=ACMT"])
        .map_err(|why| if why.contains("not a git repository") { "This folder is in no git repository. Name the files or folders to look at.".to_string() } else { format!("git: {why}") })?;
    let mut out = Vec::new();
    let mut parts = raw.split(|byte| *byte == 0);
    while let (Some(about), Some(path)) = (parts.next(), parts.next()) {
        // ":<old mode> <new mode> <old blob> <new blob> <status>"
        let about = String::from_utf8_lossy(about).into_owned();
        let words: Vec<&str> = about.split_whitespace().collect();
        let (Some(mode), Some(blob)) = (words.get(1), words.get(3)) else { return Err("git answered with something this tool does not read.".into()) };
        // Another repository inside this one: its commit is named, and nothing of it is here.
        if *mode == "160000" {
            continue;
        }
        out.push(Text { name: shown(&path_of(path).display().to_string()), from: Place::Staged { repository: folder.to_path_buf(), blob: blob.to_string() } });
    }
    Ok(out)
}

/// The files named, and for a folder what git would let out of it: what it
/// tracks and what is new, and not what is ignored. Every file of a folder
/// that is in no repository.
pub fn named(paths: &[PathBuf]) -> Result<Vec<Text>, String> {
    let mut files: BTreeSet<PathBuf> = BTreeSet::new();
    for path in paths {
        let about = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if !about.is_dir() {
            files.insert(path.clone());
            continue;
        }
        match git(path, &["ls-files", "-z", "--cached", "--others", "--exclude-standard"]) {
            // One that git tracks and that is gone from the folder has nothing to read.
            Ok(list) => files.extend(list.split(|byte| *byte == 0).filter(|name| !name.is_empty()).map(|name| path.join(path_of(name))).filter(|file| file.is_file())),
            Err(_) => walk(path, &mut files)?,
        }
    }
    Ok(files.into_iter().map(|path| Text { name: shown(&path.display().to_string()), from: Place::File(path) }).collect())
}

fn walk(folder: &Path, into: &mut BTreeSet<PathBuf>) -> Result<(), String> {
    for entry in std::fs::read_dir(folder).map_err(|e| format!("{}: {e}", folder.display()))? {
        let entry = entry.map_err(|e| format!("{}: {e}", folder.display()))?;
        // Not through a link: it can lead out of the folder, or back into it.
        let kind = entry.file_type().map_err(|e| format!("{}: {e}", entry.path().display()))?;
        if kind.is_dir() && !LEFT_OUT.iter().any(|name| entry.file_name() == *name) {
            walk(&entry.path(), into)?;
        } else if kind.is_file() {
            into.insert(entry.path());
        }
    }
    Ok(())
}

/// A text in parts of one batch at most, each with the lines before it.
pub fn parts(text: &[u8]) -> Vec<(usize, &[u8])> {
    let (mut out, mut at, mut lines) = (Vec::new(), 0, 0);
    loop {
        let end = text.len().min(at + BATCH);
        out.push((lines, &text[at..end]));
        if end == text.len() {
            return out;
        }
        let next = end - OVERLAP;
        lines += text[at..next].iter().filter(|byte| **byte == b'\n').count();
        at = next;
    }
}

/// A secret found in a file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Found {
    pub file: String,
    pub line: usize,
    pub team: String,
    pub secret: String,
}

/// What was looked at and what was found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Checked {
    pub files: usize,
    pub found: Vec<Found>,
    /// Files that could not be read.
    pub unread: Vec<String>,
    /// The Vault had a value to look for.
    pub looked: bool,
    /// The Vault has secrets it could not look for.
    pub not_all: bool,
}

impl Checked {
    /// Takes in the Vault's answer for one batch: `sent` is each piece's
    /// file, and the lines before it.
    pub fn take(&mut self, answer: &serde_json::Value, sent: &[(String, usize)]) -> Result<(), String> {
        let wrong = || "Flowsta Vault answered with something this tool does not read.".to_string();
        let (looked, found) = (answer["looked"].as_bool().ok_or_else(wrong)?, answer["found"].as_array().ok_or_else(wrong)?);
        self.looked |= looked;
        self.not_all |= answer["not_all"].as_bool().unwrap_or(false);
        for one in found {
            let (file, before) = one["piece"].as_u64().and_then(|piece| sent.get(piece as usize)).ok_or_else(wrong)?;
            let (Some(line), Some(team), Some(secret)) = (one["line"].as_u64(), one["team"].as_str(), one["secret"].as_str()) else { return Err(wrong()) };
            let (team, secret) = (shown(team), shown(secret));
            // Found again where two parts of one file overlap: the first place is said.
            if !self.found.iter().any(|have| have.file == *file && have.team == team && have.secret == secret) {
                self.found.push(Found { file: file.clone(), line: before + line as usize, team, secret });
            }
        }
        Ok(())
    }

    /// Nothing was found, and everything there was to read was read.
    pub fn ok(&self) -> bool {
        self.found.is_empty() && self.unread.is_empty()
    }

    pub fn text(&self) -> String {
        let count = |n: usize| if n == 1 { "1 file".to_string() } else { format!("{n} files") };
        let mut lines: Vec<String> = self.found.iter().map(|one| format!("{}:{}  holds {}, a secret of {}", one.file, one.line, one.secret, one.team)).collect();
        if !self.found.is_empty() {
            lines.push("Take it out before this goes anywhere. Where it has been out already, change the value where it comes from.".into());
        } else if self.files == 0 && self.unread.is_empty() {
            return "There is nothing to look at: no file is staged, or the folder is empty.".into();
        } else if !self.looked && !self.not_all {
            lines.push("Your Vault holds no team secret to look for.".into());
        } else if self.files > 0 {
            lines.push(format!("None of your teams' secrets that could be looked for is in {}.", count(self.files)));
        }
        if self.not_all {
            lines.push("Not every secret could be looked for: a value under 12 characters is not, nor is one that has not reached your Vault.".into());
        }
        lines.extend(self.unread.iter().map(|name| format!("{name}: could not be read, so it was not looked at")));
        lines.join("\n")
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "ok": self.ok(),
            "files": self.files,
            "found": self.found.iter().map(|one| serde_json::json!({ "file": one.file, "line": one.line, "team": one.team, "secret": one.secret })).collect::<Vec<_>>(),
            "unread": self.unread,
            "looked": self.looked,
            "not_all": self.not_all,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn run(folder: &Path, words: &[&str]) {
        // Nothing of this account's git settings takes part.
        let ran = Command::new("git").arg("-C").arg(folder).args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false"]).args(words).env("GIT_CONFIG_GLOBAL", folder.join("none")).env("GIT_CONFIG_NOSYSTEM", "1").output().expect("git runs");
        assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stderr));
    }

    #[test]
    fn what_is_staged_is_read_as_it_would_be_committed() {
        let folder = tempfile::tempdir().unwrap();
        let at = folder.path();
        run(at, &["init", "-q"]);
        std::fs::create_dir(at.join("src")).unwrap();
        std::fs::write(at.join("src/a b.txt"), "staged\n").unwrap();
        std::fs::write(at.join("other.txt"), "not staged\n").unwrap();
        assert!(staged(at).unwrap().is_empty());
        // Before the first commit, and from a folder inside.
        run(at, &["add", "src/a b.txt"]);
        std::fs::write(at.join("src/a b.txt"), "changed since\n").unwrap();
        for from in [at.to_path_buf(), at.join("src")] {
            let found = staged(&from).unwrap();
            assert_eq!(found.iter().map(|text| text.name.replace('\\', "/")).collect::<Vec<_>>(), ["src/a b.txt"]);
            assert_eq!(found[0].read().unwrap(), b"staged\n");
        }
        run(at, &["commit", "-q", "-m", "one"]);
        assert!(staged(at).unwrap().is_empty());
        // One that is taken out has nothing to read.
        run(at, &["rm", "-q", "-f", "src/a b.txt"]);
        assert!(staged(at).unwrap().is_empty());
        let none = tempfile::tempdir().unwrap();
        assert!(staged(none.path()).unwrap_err().contains("Name the files"));
    }

    #[test]
    fn a_folder_gives_what_git_would_let_out_and_everything_where_there_is_no_git() {
        let folder = tempfile::tempdir().unwrap();
        let at = folder.path();
        for (name, text) in [("a.txt", "a"), ("ignored.env", "b"), ("node_modules/x.js", "c"), ("deep/er/b.txt", "d")] {
            std::fs::create_dir_all(at.join(name).parent().unwrap()).unwrap();
            std::fs::write(at.join(name), text).unwrap();
        }
        let names = |paths: &[PathBuf]| named(paths).unwrap().iter().map(|text| PathBuf::from(&text.name).strip_prefix(at).unwrap().display().to_string().replace('\\', "/")).collect::<Vec<_>>();
        assert_eq!(names(&[at.to_path_buf()]), ["a.txt", "deep/er/b.txt", "ignored.env"]);
        std::fs::write(at.join(".gitignore"), "*.env\nnode_modules\n").unwrap();
        run(at, &["init", "-q"]);
        assert_eq!(names(&[at.to_path_buf()]), [".gitignore", "a.txt", "deep/er/b.txt"]);
        assert_eq!(names(&[at.join("ignored.env"), at.join("deep"), at.join("deep")]), ["deep/er/b.txt", "ignored.env"], "one named by itself is looked at");
        assert!(named(&[at.join("not there")]).is_err());
    }

    #[test]
    fn a_long_file_goes_in_parts_that_overlap_and_the_lines_are_counted_on() {
        assert_eq!(parts(b""), [(0, &b""[..])]);
        assert_eq!(parts(b"a\nb"), [(0, &b"a\nb"[..])]);
        let text: Vec<u8> = b"1234567\n".iter().copied().cycle().take(BATCH * 2 + 5).collect();
        let all = parts(&text);
        assert!(all.len() == 3 && all.iter().all(|(_, part)| part.len() <= BATCH));
        let mut at = 0;
        for (lines, part) in &all {
            assert_eq!(*lines, at / 8);
            assert_eq!(&&text[at..at + part.len()], part);
            at += BATCH - OVERLAP;
        }
        assert_eq!(all.last().unwrap().1.last(), text.last());
    }

    #[test]
    fn the_answer_names_the_file_the_line_and_the_secret() {
        let sent = [("a.js".to_string(), 0), ("b.js".to_string(), 0), ("b.js".to_string(), 100)];
        let mut checked = Checked { files: 2, ..Default::default() };
        let hit = |piece: u64, line: u64| json!({ "piece": piece, "line": line, "team": "Tool\u{1b}[2J Co", "secret": "deploy_key" });
        checked.take(&json!({ "found": [hit(1, 105), hit(2, 5)], "looked": true, "not_all": false }), &sent).unwrap();
        assert_eq!(checked.found, [Found { file: "b.js".into(), line: 105, team: "Tool\u{FFFD}[2J Co".into(), secret: "deploy_key".into() }]);
        assert!(!checked.ok() && checked.text().starts_with("b.js:105  holds deploy_key, a secret of Tool") && !checked.text().contains('\u{1b}'));
        assert_eq!(checked.json()["found"][0]["line"], 105);
        for wrong in [json!({}), json!({ "looked": true }), json!({ "found": [hit(9, 1)], "looked": true }), json!({ "found": [{ "piece": 0 }], "looked": true })] {
            assert!(Checked::default().take(&wrong, &sent).is_err(), "an answer that does not read is never a clean one");
        }

        let clean = |files: usize, looked: bool, not_all: bool| Checked { files, looked, not_all, ..Default::default() };
        assert!(clean(3, true, false).ok() && clean(3, true, false).text().contains("is in 3 files"));
        assert!(clean(1, true, true).text().contains("1 file.\nNot every secret"));
        assert!(clean(1, false, false).text().contains("holds no team secret"));
        assert!(clean(0, false, false).text().starts_with("There is nothing to look at"));
        let unread = Checked { unread: vec!["big".into()], ..clean(1, true, false) };
        assert!(!unread.ok() && unread.text().contains("big: could not be read"));
    }
}
