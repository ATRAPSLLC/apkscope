//! A reader of `dexdump -a -d -f -h` listings, the ground truth of the DEX
//! tests. The listings are recorded in Docker by `tests/samples/build/build.sh`
//! with the `dexdump` of Android build-tools 37.
//!
//! Only what the tests compare is parsed: the header, and per class its
//! descriptor, flags, superclass, interfaces, source file, fields and methods
//! with their code summaries, catches, positions and locals.

use std::collections::BTreeMap;

/// One field as dexdump lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub ty: String,
    pub access: u32,
    /// The hidden API flags, if listed.
    pub hiddenapi: Option<u32>,
    /// The static value as printed, if any.
    pub value: Option<String>,
}

/// One catch range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catch {
    pub start: u32,
    pub end: u32,
    /// (descriptor or `<any>`, address)
    pub handlers: Vec<(String, u32)>,
}

/// One local as dexdump lists it: start, end, register, name, descriptor, signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Local {
    pub start: u32,
    pub end: u32,
    pub reg: u32,
    pub name: String,
    pub descriptor: String,
    pub signature: Option<String>,
}

/// One method's code summary.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Code {
    pub registers: u32,
    pub ins: u32,
    pub outs: u32,
    pub insns_size: u32,
    /// The disassembly lines after the `|`: `0000: invoke-direct {v0} ...`.
    pub insns: Vec<String>,
    pub catches: Vec<Catch>,
    pub positions: Vec<(u32, u32)>,
    pub locals: Vec<Local>,
}

/// One method as dexdump lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Method {
    pub name: String,
    pub ty: String,
    pub access: u32,
    /// The hidden API flags, if listed.
    pub hiddenapi: Option<u32>,
    pub method_idx: u32,
    pub code: Option<Code>,
}

/// One class as dexdump lists it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Class {
    pub descriptor: String,
    pub access: u32,
    pub superclass: Option<String>,
    pub interfaces: Vec<String>,
    pub static_fields: Vec<Field>,
    pub instance_fields: Vec<Field>,
    pub direct_methods: Vec<Method>,
    pub virtual_methods: Vec<Method>,
    pub source_file_idx: Option<u32>,
    pub source_file: Option<String>,
}

/// A whole listing.
#[derive(Debug, Clone, Default)]
pub struct Listing {
    pub header: BTreeMap<String, String>,
    pub classes: Vec<Class>,
    /// The annotation block of each class index that has one (lines after
    /// `Class #N annotations:` up to the blank line).
    pub annotations: BTreeMap<usize, Vec<String>>,
    /// Each `Method handle #N:` and `Call site #N:` block, header line
    /// included, in order.
    pub handles: Vec<Vec<String>>,
    pub call_sites: Vec<Vec<String>>,
}

/// Returns the text between the first and last `'` of `s`.
fn quoted(s: &str) -> String {
    let a = s.find('\'').unwrap();
    let b = s.rfind('\'').unwrap();
    s[a + 1..b].to_string()
}

/// Parses `0x1234` or `1234 (...)` style numbers at the start of `s`. A
/// negative number is its 32-bit pattern: dexdump prints `NO_INDEX` as `-1`
/// (`source_file_idx : -1 (unknown)`).
fn number(s: &str) -> u32 {
    let s = s.trim();
    let first = s.split_whitespace().next().unwrap();
    if let Some(h) = first.strip_prefix("0x") {
        u32::from_str_radix(h, 16).unwrap()
    } else if first.starts_with('-') {
        first.parse::<i32>().unwrap() as u32
    } else {
        first.parse().unwrap()
    }
}

/// Returns the value after ` : ` of a `key : value` line.
fn value(line: &str) -> &str {
    line.split_once(": ")
        .map(|(_, v)| v)
        .unwrap_or("")
        .trim_end()
}

/// Parses a listing.
pub fn parse(text: &str) -> Listing {
    let mut listing = Listing::default();
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    // Header.
    while i < lines.len() && !lines[i].starts_with("DEX file header:") {
        i += 1;
    }
    i += 1;
    while i < lines.len() && !lines[i].is_empty() {
        if let Some((k, v)) = lines[i].split_once(':') {
            listing
                .header
                .insert(k.trim().to_string(), v.trim().to_string());
        }
        i += 1;
    }
    // Classes: the detail blocks start with "Class #N            -".
    while i < lines.len() {
        let line = lines[i];
        if let Some(rest) = line
            .strip_prefix("Class #")
            .and_then(|r| r.strip_suffix(" annotations:"))
        {
            let idx: usize = rest.parse().unwrap();
            let mut block = Vec::new();
            i += 1;
            while i < lines.len() && !lines[i].is_empty() {
                block.push(lines[i].to_string());
                i += 1;
            }
            listing.annotations.insert(idx, block);
            continue;
        }
        if line.starts_with("Method handle #") || line.starts_with("Call site #") {
            let mut block = vec![line.to_string()];
            i += 1;
            while i < lines.len() && lines[i].starts_with("  ") {
                block.push(lines[i].to_string());
                i += 1;
            }
            if line.starts_with("Method") {
                listing.handles.push(block);
            } else {
                listing.call_sites.push(block);
            }
            continue;
        }
        if line.starts_with("Class #") && line.trim_end().ends_with('-') && !line.contains("header")
        {
            let (class, next) = parse_class(&lines, i + 1);
            listing.classes.push(class);
            i = next;
        } else {
            i += 1;
        }
    }
    listing
}

/// Which member list a class block is in.
#[derive(Clone, Copy, PartialEq)]
enum Section {
    None,
    Interfaces,
    Static,
    Instance,
    Direct,
    Virtual,
}

/// Parses one class block from `i`; returns it and the index after it.
fn parse_class(lines: &[&str], mut i: usize) -> (Class, usize) {
    let mut c = Class::default();
    let mut section = Section::None;
    while i < lines.len() {
        let line = lines[i];
        if line.starts_with("Class #")
            || line.starts_with("Method handle #")
            || line.starts_with("Call site #")
        {
            break;
        }
        let t = line.trim_start();
        if t.starts_with("Class descriptor") {
            c.descriptor = quoted(t);
        } else if t.starts_with("Access flags") && line.starts_with("  Access") {
            c.access = number(value(t));
        } else if t.starts_with("Superclass") {
            c.superclass = Some(quoted(t));
        } else if t.starts_with("Interfaces") {
            section = Section::Interfaces;
        } else if t.starts_with("Static fields") {
            section = Section::Static;
        } else if t.starts_with("Instance fields") {
            section = Section::Instance;
        } else if t.starts_with("Direct methods") {
            section = Section::Direct;
        } else if t.starts_with("Virtual methods") {
            section = Section::Virtual;
        } else if t.starts_with("source_file_idx") {
            let v = value(t);
            let idx = number(v);
            c.source_file_idx = Some(idx);
            if let (Some(a), Some(b)) = (v.find('('), v.rfind(')')) {
                c.source_file = Some(v[a + 1..b].to_string());
            }
        } else if t.starts_with('#') && line.starts_with("    #") {
            match section {
                Section::Interfaces => c.interfaces.push(quoted(t)),
                Section::Static | Section::Instance => {
                    let (f, next) = parse_field(lines, i + 1);
                    if section == Section::Static {
                        c.static_fields.push(f);
                    } else {
                        c.instance_fields.push(f);
                    }
                    i = next;
                    continue;
                }
                Section::Direct | Section::Virtual => {
                    let (m, next) = parse_method(lines, i + 1);
                    if section == Section::Direct {
                        c.direct_methods.push(m);
                    } else {
                        c.virtual_methods.push(m);
                    }
                    i = next;
                    continue;
                }
                Section::None => {}
            }
        }
        i += 1;
    }
    (c, i)
}

/// Parses a field's lines from `i`.
fn parse_field(lines: &[&str], mut i: usize) -> (Field, usize) {
    let mut f = Field {
        name: String::new(),
        ty: String::new(),
        access: 0,
        hiddenapi: None,
        value: None,
    };
    while i < lines.len() && lines[i].starts_with("      ") {
        let t = lines[i].trim_start();
        if t.starts_with("name") {
            f.name = quoted(t);
        } else if t.starts_with("type") {
            f.ty = quoted(t);
        } else if t.starts_with("access") {
            f.access = number(value(t));
        } else if t.starts_with("hiddenapi") {
            f.hiddenapi = Some(number(value(t)));
        } else if t.starts_with("value") {
            f.value = Some(value(t).to_string());
        }
        i += 1;
    }
    (f, i)
}

/// Parses a method's lines from `i`.
fn parse_method(lines: &[&str], mut i: usize) -> (Method, usize) {
    let mut m = Method {
        name: String::new(),
        ty: String::new(),
        access: 0,
        hiddenapi: None,
        method_idx: 0,
        code: None,
    };
    while i < lines.len() {
        let line = lines[i];
        let t = line.trim_start();
        if line.starts_with("    #")
            || line.starts_with("  ") && !line.starts_with("    ")
            || line.is_empty()
            || line.starts_with("Class #")
        {
            if line.is_empty() {
                i += 1;
            }
            break;
        }
        if t.starts_with("name ") {
            m.name = quoted(t);
        } else if t.starts_with("type ") {
            m.ty = quoted(t);
        } else if t.starts_with("access ") {
            m.access = number(value(t));
        } else if t.starts_with("hiddenapi") {
            m.hiddenapi = Some(number(value(t)));
        } else if t.starts_with("method_idx") {
            m.method_idx = number(value(t));
        } else if t.starts_with("code ") && t.trim_end().ends_with('-') {
            let (code, next) = parse_code(lines, i + 1);
            m.code = Some(code);
            i = next;
            continue;
        }
        i += 1;
    }
    (m, i)
}

/// Parses a code block from `i`.
fn parse_code(lines: &[&str], mut i: usize) -> (Code, usize) {
    let mut c = Code::default();
    #[derive(PartialEq)]
    enum Part {
        Head,
        Catches,
        Positions,
        Locals,
    }
    let mut part = Part::Head;
    while i < lines.len() {
        let line = lines[i];
        if line.is_empty()
            || line.starts_with("    #")
            || line.starts_with("  ") && !line.starts_with("    ") && !line.starts_with("      ")
        {
            break;
        }
        let t = line.trim_start();
        if line.len() > 7 && line.as_bytes()[6] == b':' && !line.starts_with(' ') {
            // Disassembly: "0017c0: 2200 1c00   |0000: new-instance ..."
            if let Some((_, rest)) = line.split_once('|')
                && !rest.starts_with('[')
            {
                c.insns.push(rest.to_string());
            }
        } else if t.starts_with("registers") {
            c.registers = number(value(t));
        } else if t.starts_with("ins ") {
            c.ins = number(value(t));
        } else if t.starts_with("outs") {
            c.outs = number(value(t));
        } else if t.starts_with("insns size") {
            c.insns_size = number(value(t));
        } else if t.starts_with("catches") {
            part = Part::Catches;
        } else if t.starts_with("positions") {
            part = Part::Positions;
        } else if t.starts_with("locals") {
            part = Part::Locals;
        } else {
            match part {
                Part::Catches => {
                    if t.starts_with("0x") {
                        let (a, b) = t.split_once(" - ").unwrap();
                        c.catches.push(Catch {
                            start: number(a),
                            end: number(b),
                            handlers: Vec::new(),
                        });
                    } else if let Some((d, addr)) = t.split_once(" -> ") {
                        c.catches
                            .last_mut()
                            .unwrap()
                            .handlers
                            .push((d.to_string(), number(addr)));
                    }
                }
                Part::Positions => {
                    let (a, l) = t.split_once(" line=").unwrap();
                    c.positions
                        .push((number(a), l.parse::<i64>().unwrap() as u32));
                }
                Part::Locals => {
                    let (range, rest) = t.split_once(" reg=").unwrap();
                    let (a, b) = range.split_once(" - ").unwrap();
                    let mut parts = rest.splitn(4, ' ');
                    let reg = parts.next().unwrap().parse().unwrap();
                    let name = parts.next().unwrap().to_string();
                    let descriptor = parts.next().unwrap().to_string();
                    let signature = parts.next().map(str::to_string);
                    c.locals.push(Local {
                        start: number(a),
                        end: number(b),
                        reg,
                        name,
                        descriptor,
                        signature,
                    });
                }
                Part::Head => {}
            }
        }
        i += 1;
    }
    (c, i)
}
