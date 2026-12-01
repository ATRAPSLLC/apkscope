//! The output folder: files under it, and the log written to `report.txt`.

use std::{
    collections::{BTreeMap, HashSet},
    fmt::{Display, Write as _},
    io,
    path::{Path, PathBuf},
};

use apkscope::{Note, Notes};

/// The output folder of one input (or of one APK inside a bundle).
pub struct Out {
    root: PathBuf,
    report: String,
    written: HashSet<PathBuf>,
    files: usize,
    errors: usize,
    notes: BTreeMap<String, usize>,
    first_error: Option<io::Error>,
    appended: BTreeMap<String, String>,
}

impl Out {
    /// Creates the folder (it may exist already).
    pub fn new(root: PathBuf) -> io::Result<Self> {
        std::fs::create_dir_all(&root)?;
        Ok(Out {
            root,
            report: String::new(),
            written: HashSet::new(),
            files: 0,
            errors: 0,
            notes: BTreeMap::new(),
            first_error: None,
            appended: BTreeMap::new(),
        })
    }

    /// Returns the folder of a nested input at `path` (sanitised).
    pub fn child(&mut self, path: &str) -> Option<Out> {
        let dir = self.root.join(sanitise(path));
        match Out::new(dir) {
            Ok(o) => Some(o),
            Err(e) => {
                self.io_error(e);
                None
            }
        }
    }

    /// Adds a nested folder's counts to this one's and writes its report.
    pub fn absorb(&mut self, child: Out) {
        self.files += child.files;
        self.errors += child.errors;
        for (k, n) in &child.notes {
            *self.notes.entry(k.clone()).or_default() += n;
        }
        if let Err(e) = child.finish() {
            self.io_error(e);
        }
    }

    /// Writes one line to the log.
    pub fn log(&mut self, line: impl Display) {
        let _ = writeln!(self.report, "{line}");
    }

    /// Writes an item that could not be read to the log.
    pub fn error(&mut self, at: impl Display, e: impl Display) {
        self.errors += 1;
        let _ = writeln!(self.report, "! {at}: {e}");
    }

    /// Writes notes to the log, each with its meaning.
    pub fn notes<'n>(&mut self, at: impl Display, notes: impl IntoIterator<Item = &'n Note>) {
        for n in notes {
            *self.notes.entry(format!("{:?}", n.kind)).or_default() += 1;
            let _ = writeln!(
                self.report,
                "~ {at}: {:?} at {:#x} (declared {:#x}, actual {:#x}): {}",
                n.kind,
                n.offset,
                n.declared,
                n.actual,
                n.kind.describe()
            );
        }
    }

    /// Writes the notes a collector holds, and how many it dropped.
    pub fn collected(&mut self, at: impl Display + Copy, notes: &Notes) {
        self.notes(at, notes.iter());
        if notes.dropped() > 0 {
            self.log(format_args!(
                "~ {at}: {} more notes past the limit",
                notes.dropped()
            ));
        }
    }

    /// Writes `data` to `path` under the folder (sanitised; a name used
    /// before gets a suffix).
    pub fn file(&mut self, path: &str, data: &[u8]) {
        let mut target = self.root.join(sanitise(path));
        let mut n = 1;
        while self.written.contains(&target) {
            target = self.root.join(format!("{}~{n}", sanitise(path).display()));
            n += 1;
        }
        self.written.insert(target.clone());
        let result = target
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| std::fs::write(&target, data));
        match result {
            Ok(()) => self.files += 1,
            Err(e) => self.io_error(e),
        }
    }

    /// Writes text to `path` under the folder.
    pub fn text(&mut self, path: &str, text: &str) {
        self.file(path, text.as_bytes());
    }

    /// Appends text to `path` under the folder, written when the folder
    /// is finished.
    pub fn append(&mut self, path: &str, text: &str) {
        self.appended
            .entry(path.to_owned())
            .or_default()
            .push_str(text);
    }

    fn io_error(&mut self, e: io::Error) {
        self.errors += 1;
        let _ = writeln!(self.report, "! output: {e}");
        self.first_error.get_or_insert(e);
    }

    /// Writes `report.txt` with the totals at its head, and returns them.
    pub fn finish(mut self) -> io::Result<String> {
        for (path, text) in std::mem::take(&mut self.appended) {
            self.text(&path, &text);
        }
        let mut head = format!(
            "{} files written, {} items not read, {} notes\n",
            self.files,
            self.errors,
            self.notes.values().sum::<usize>()
        );
        for (k, n) in &self.notes {
            let _ = writeln!(head, "  {n:>7} {k}");
        }
        let text = format!("{head}\n{}", self.report);
        std::fs::write(self.root.join("report.txt"), text)?;
        if let Some(e) = self.first_error {
            return Err(e);
        }
        Ok(format!(
            "{}: {}",
            self.root.display(),
            head.lines().next().unwrap_or("")
        ))
    }

    /// The folder.
    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// Turns an archive path into a relative path that stays inside the folder:
/// no root, no `.` or `..`, no empty or control characters, each part at
/// most 128 bytes.
pub fn sanitise(path: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.split(['/', '\\']) {
        if part.is_empty() || part == "." || part == ".." {
            continue;
        }
        let mut clean: String = part
            .chars()
            .map(|c| if c.is_control() || c == ':' { '_' } else { c })
            .collect();
        if clean.len() > 128 {
            let mut end = 128;
            while !clean.is_char_boundary(end) {
                end -= 1;
            }
            clean.truncate(end);
        }
        out.push(clean);
    }
    if out.as_os_str().is_empty() {
        out.push("_");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_names_stay_inside() {
        assert_eq!(sanitise("../../etc/passwd"), PathBuf::from("etc/passwd"));
        assert_eq!(sanitise("/abs/x"), PathBuf::from("abs/x"));
        assert_eq!(sanitise("a\\..\\b"), PathBuf::from("a/b"));
        assert_eq!(sanitise("a/\u{0}b"), PathBuf::from("a/_b"));
        assert_eq!(sanitise(".."), PathBuf::from("_"));
    }
}
