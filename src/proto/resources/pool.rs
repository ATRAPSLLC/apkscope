//! Value pool and name tables for flattening protobuf resource tables.

use core::cmp::Ordering;
use std::collections::HashMap;

use crate::{
    arsc::{Config, types::NO_ENTRY},
    error::Result,
    proto::{int, repeated, text},
    res::pool::{Encoding, StringPool, StyleSpan},
    wire::Fields,
};

use super::Item;

/// The priority of a file path in the value pool.
pub const HIGH: u32 = 1;

/// The priority of every other string in the value pool.
pub const NORMAL: u32 = 0x7fff_ffff;

/// A string of the value pool.
#[derive(Debug)]
struct Pooled<'a> {
    /// The text.
    text: &'a str,
    /// Its priority.
    priority: u32,
    /// The configuration it was first used in.
    config: Config,
    /// The values using it.
    uses: u32,
}

/// A styled string of the value pool.
#[derive(Debug)]
struct Styled<'a> {
    /// The text.
    text: &'a str,
    /// The configuration it is used in.
    config: Config,
    /// Each span: its tag as a pool string, its first and last unit.
    spans: Vec<(usize, u32, u32)>,
    /// The values using it.
    uses: u32,
}

/// The value pool as aapt2 builds it.
#[derive(Debug, Default)]
pub struct Pool<'a> {
    /// The strings, in first use order.
    strings: Vec<Pooled<'a>>,
    /// The strings of each text.
    index: HashMap<&'a str, Vec<usize>>,
    /// The styled strings, in use order.
    styles: Vec<Styled<'a>>,
}

/// Where the pool placed each string and style.
#[derive(Debug)]
pub struct Layout {
    /// The pool index of each string (`NO_ENTRY` for one dropped).
    pub strings: Vec<u32>,
    /// The pool index of each style (`NO_ENTRY` for one dropped).
    pub styles: Vec<u32>,
}

impl<'a> Pool<'a> {
    /// Adds a use of `text` at `priority` (`MakeRef`): the string of that
    /// text and priority, or a new one in `config`.
    pub fn string(&mut self, text: &'a str, priority: u32, config: Config) -> usize {
        let strings = &self.strings;
        let found = self.index.get(text).and_then(|candidates| {
            candidates
                .iter()
                .copied()
                .find(|&i| strings.get(i).is_some_and(|s| s.priority == priority))
        });
        if let Some(i) = found {
            if let Some(s) = self.strings.get_mut(i) {
                s.uses = s.uses.saturating_add(1);
            }
            return i;
        }
        let i = self.strings.len();
        self.strings.push(Pooled {
            text,
            priority,
            config,
            uses: 1,
        });
        self.index.entry(text).or_default().push(i);
        i
    }

    /// Adds a `StyledString` message used in `config`: a new style, its
    /// tags as strings of the configuration with none.
    pub fn styled(&mut self, fields: Fields<'a>, config: Config) -> Result<usize> {
        let value = text(fields.clone(), 1)?.unwrap_or("");
        let mut spans = Vec::new();
        for span in repeated(fields, 2, |f| f) {
            let span = span?;
            let tag = self.string(
                text(span.clone(), 1)?.unwrap_or(""),
                NORMAL,
                Config::default(),
            );
            let first = (int(span.clone(), 2)? & 0xffff_ffff) as u32;
            let last = (int(span, 3)? & 0xffff_ffff) as u32;
            spans.push((tag, first, last));
        }
        self.styles.push(Styled {
            text: value,
            config,
            spans,
            uses: 1,
        });
        Ok(self.styles.len().saturating_sub(1))
    }

    /// Drops a use of `item`'s string or style. The tags of a style stay
    /// used, as aapt2 prunes strings before the styles holding them.
    pub fn release(&mut self, item: Item) {
        match item {
            Item::String(i) => {
                if let Some(s) = self.strings.get_mut(i) {
                    s.uses = s.uses.saturating_sub(1);
                }
            }
            Item::Styled(i) => {
                if let Some(s) = self.styles.get_mut(i) {
                    s.uses = s.uses.saturating_sub(1);
                }
            }
            Item::Typed(..) | Item::Macro => {}
        }
    }

    /// Prunes and orders the pool (`Prune`, then `Sort` by priority,
    /// configuration and bytes), writes it in UTF-8 to `out` and returns
    /// where each string and style went.
    pub fn finish(&self, out: &mut Vec<u8>) -> Result<Layout> {
        let order = |(pa, ca, ta): (u32, &Config, &str), (pb, cb, tb): (u32, &Config, &str)| {
            pa.cmp(&pb)
                .then_with(|| ca.compare(cb))
                .then_with(|| ta.as_bytes().cmp(tb.as_bytes()))
        };
        let mut styles: Vec<usize> = (0..self.styles.len())
            .filter(|&i| self.styles.get(i).is_some_and(|s| s.uses > 0))
            .collect();
        styles.sort_by(|&a, &b| match (self.styles.get(a), self.styles.get(b)) {
            (Some(x), Some(y)) => order((NORMAL, &x.config, x.text), (NORMAL, &y.config, y.text)),
            _ => Ordering::Equal,
        });
        let mut strings: Vec<usize> = (0..self.strings.len())
            .filter(|&i| self.strings.get(i).is_some_and(|s| s.uses > 0))
            .collect();
        strings.sort_by(|&a, &b| match (self.strings.get(a), self.strings.get(b)) {
            (Some(x), Some(y)) => order(
                (x.priority, &x.config, x.text),
                (y.priority, &y.config, y.text),
            ),
            _ => Ordering::Equal,
        });
        let mut layout = Layout {
            strings: vec![NO_ENTRY; self.strings.len()],
            styles: vec![NO_ENTRY; self.styles.len()],
        };
        for (at, &i) in (0u32..).zip(&styles) {
            if let Some(slot) = layout.styles.get_mut(i) {
                *slot = at;
            }
        }
        let first = u32::try_from(styles.len()).unwrap_or(u32::MAX);
        for (at, &i) in (first..).zip(&strings) {
            if let Some(slot) = layout.strings.get_mut(i) {
                *slot = at;
            }
        }
        let texts: Vec<&str> = styles
            .iter()
            .filter_map(|&i| self.styles.get(i).map(|s| s.text))
            .chain(
                strings
                    .iter()
                    .filter_map(|&i| self.strings.get(i).map(|s| s.text)),
            )
            .collect();
        let spans: Vec<Vec<StyleSpan>> = styles
            .iter()
            .filter_map(|&i| self.styles.get(i))
            .map(|s| {
                s.spans
                    .iter()
                    .map(|&(tag, first_char, last_char)| StyleSpan {
                        name: layout.strings.get(tag).copied().unwrap_or(NO_ENTRY),
                        first_char,
                        last_char,
                    })
                    .collect()
            })
            .collect();
        StringPool::write(&texts, &spans, Encoding::Utf8, out)?;
        Ok(layout)
    }
}

/// The names of a type or key pool, in first use order.
#[derive(Debug, Default)]
pub struct Names {
    /// The names.
    pub list: Vec<String>,
    /// The index of each.
    index: HashMap<String, u32>,
}

impl Names {
    /// Returns the index of `name`, added when new.
    pub fn add(&mut self, name: &str) -> u32 {
        if let Some(&i) = self.index.get(name) {
            return i;
        }
        let i = u32::try_from(self.list.len()).unwrap_or(u32::MAX);
        self.list.push(name.to_owned());
        self.index.insert(name.to_owned(), i);
        i
    }
}
