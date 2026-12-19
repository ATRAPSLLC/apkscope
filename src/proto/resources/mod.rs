//! The binary resource table `aapt2 convert` writes of a protobuf table:
//! the table read into aapt2's model (`DeserializeTableFromPb`), then laid
//! out by `TableFlattener` with the options `convert` takes by default (no
//! sparse or compact entries, no shared entry values, names kept).
//!
//! The model is aapt2's partitioned view (`GetPartitionedView`): packages
//! ordered by id then name, types by id then name, entries by id then
//! name, the first of two equal keys kept; an entry with a staged id
//! appears again at that id. Each entry's values are ordered by
//! configuration and product; two at the same pair are refused.
//!
//! The value pool is aapt2's `StringPool`. A string is shared by the values
//! that use it at one priority, keeping the configuration it was first used
//! in: a file path at high priority, other strings and the tags of styled
//! strings at normal. A styled string is never shared; styles are held apart
//! and written first. A string or style no value uses any longer (a plural
//! form given twice) is dropped. Strings and styles are then each ordered by
//! priority, configuration and bytes. The type pool (UTF-16) and the key
//! pool (UTF-8) hold names in the order the flattener first uses them.
//!
//! A package is its header, the type pool, the key pool, then per type a
//! type spec and one type chunk per configuration in configuration order,
//! then a library chunk when the package's id is 0 or shared libraries are
//! known (the table's dynamic references, and each package written so far
//! under an id other than 0x00, 0x01 or 0x7f), its overlayable chunks and
//! its staged aliases. Styleable and macro types are not written.

mod pool;
mod write;

use core::cmp::Ordering;
use std::collections::BTreeMap;

use crate::{
    arsc::{
        Config,
        entry::{
            ATTR_FEW, ATTR_MANY, ATTR_MAX, ATTR_MIN, ATTR_ONE, ATTR_OTHER, ATTR_TWO, ATTR_TYPE,
            ATTR_ZERO,
        },
    },
    error::{Error, Result},
    limits::Limits,
    proto::{configuration, id_of, int, last, message, primitive, reference_value, repeated, text},
    res::value::{TYPE_INT_BOOLEAN, TYPE_INT_DEC, TYPE_STRING},
    wire::{Fields, varint},
};

use pool::{HIGH, Layout, NORMAL, Pool};

/// The policy flag of each `OverlayableItem.Policy` value, from 1.
const POLICIES: [u32; 9] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x100];

/// The keys of a plural's forms, in the order aapt2 writes them.
const PLURAL_KEYS: [u32; 6] = [
    ATTR_ZERO, ATTR_ONE, ATTR_TWO, ATTR_FEW, ATTR_MANY, ATTR_OTHER,
];

/// Minimum serialized size of a single resource entry value (`ResTable_entry` + `Res_value`).
const MIN_VALUE_BYTES: u64 = 16;

/// Returns whether a type of `name` is dropped when writing a binary table.
fn unwritten(name: &str) -> bool {
    matches!(name.split('.').next(), Some("styleable" | "macro"))
}

/// An item of a value, its strings as pool handles.
#[derive(Debug, Clone, Copy)]
enum Item {
    /// A `Res_value` type and data.
    Typed(u8, u32),
    /// A string of the pool.
    String(usize),
    /// A styled string of the pool.
    Styled(usize),
    /// A reference to a macro, which aapt2 cannot write.
    Macro,
}

impl Item {
    /// Reads an `Item` message, its strings added to `pool` in
    /// `config`: the last of its kinds, as a protobuf reader takes a oneof.
    fn read<'a>(fields: Fields<'a>, pool: &mut Pool<'a>, config: Config) -> Result<Self> {
        let mut chosen = None;
        for field in fields {
            let field = field?;
            if (1..=7).contains(&field.number)
                && let Some(m) = field.message()
            {
                chosen = Some((field.number, m));
            }
        }
        Ok(match chosen {
            Some((1, m)) => match reference_value(m)? {
                Some((kind, id)) => Item::Typed(kind, id),
                None => Item::Macro,
            },
            Some((2 | 3, m)) => {
                Item::String(pool.string(text(m, 1)?.unwrap_or(""), NORMAL, config))
            }
            Some((4, m)) => Item::Styled(pool.styled(m, config)?),
            Some((5, m)) => Item::String(pool.string(text(m, 1)?.unwrap_or(""), HIGH, config)),
            Some((7, m)) => {
                let (kind, data) = primitive(m)?.res_value();
                Item::Typed(kind, data)
            }
            // An `Id`.
            Some(_) => Item::Typed(TYPE_INT_BOOLEAN, 0),
            None => {
                return Err(Error::NotFound {
                    what: "resource table item",
                });
            }
        })
    }

    /// Reads the `Item` at field `number` of `fields`, one with no kind
    /// when it is absent.
    fn at<'a>(
        fields: Fields<'a>,
        number: u32,
        pool: &mut Pool<'a>,
        config: Config,
    ) -> Result<Self> {
        Item::read(
            message(fields, number)?.unwrap_or(Fields::new(&[], 0, 0)),
            pool,
            config,
        )
    }

    /// Returns the `Res_value` type and data, the pool laid out as `layout`.
    fn res_value(self, layout: &Layout) -> Result<(u8, u32)> {
        let found = match self {
            Item::Typed(kind, data) => Some((kind, data)),
            Item::String(i) => layout.strings.get(i).map(|&at| (TYPE_STRING, at)),
            Item::Styled(i) => layout.styles.get(i).map(|&at| (TYPE_STRING, at)),
            Item::Macro => {
                return Err(Error::Unsupported {
                    what: "resource table reference to a macro",
                    value: 0,
                });
            }
        };
        found.ok_or(Error::NotFound {
            what: "resource table pool string",
        })
    }
}

/// A map value: its parent, its keys and items.
#[derive(Debug, Clone)]
struct Map {
    /// The parent a style names (`Some(0)` for one without an id).
    parent: Option<u32>,
    /// Each key (0 for one without an id) and item.
    entries: Vec<(u32, Item)>,
    /// Whether it is a style, whose entries aapt2 orders by key.
    style: bool,
}

/// A value: an item or a map.
#[derive(Debug, Clone)]
enum Body {
    /// An item.
    Item(Item),
    /// A map.
    Map(Map),
}

/// A value and whether it may be overridden.
#[derive(Debug, Clone)]
struct Value {
    /// The value.
    body: Body,
    /// Whether it is weak.
    weak: bool,
}

impl Value {
    /// Reads a `Value` message, its strings added to `pool` in `config`.
    fn read<'a>(fields: Fields<'a>, pool: &mut Pool<'a>, config: Config) -> Result<Self> {
        let weak = int(fields.clone(), 3)? != 0;
        let mut chosen = None;
        for field in fields {
            let field = field?;
            if matches!(field.number, 4 | 5)
                && let Some(m) = field.message()
            {
                chosen = Some((field.number, m));
            }
        }
        let body = match chosen {
            Some((4, m)) => Body::Item(Item::read(m, pool, config)?),
            Some((_, m)) => Body::Map(Value::compound(m, pool, config)?),
            None => {
                return Err(Error::NotFound {
                    what: "resource table value",
                });
            }
        };
        Ok(Value { body, weak })
    }

    /// Reads a `CompoundValue` as the map aapt2 writes of it
    /// (`MapFlattenVisitor`).
    fn compound<'a>(fields: Fields<'a>, pool: &mut Pool<'a>, config: Config) -> Result<Map> {
        let mut chosen = None;
        for field in fields {
            let field = field?;
            if (1..=6).contains(&field.number)
                && let Some(m) = field.message()
            {
                chosen = Some((field.number, m));
            }
        }
        let key_of = |reference: Option<Fields<'_>>| -> Result<u32> {
            Ok(match reference {
                Some(r) => (int(r, 2)? & 0xffff_ffff) as u32,
                None => 0,
            })
        };
        let mut map = Map {
            parent: None,
            entries: Vec::new(),
            style: false,
        };
        match chosen {
            Some((1, attr)) => {
                let flags = (int(attr.clone(), 1)? & 0xffff_ffff) as u32;
                let min = (int(attr.clone(), 2)? & 0xffff_ffff) as u32;
                let max = (int(attr.clone(), 3)? & 0xffff_ffff) as u32;
                map.entries
                    .push((ATTR_TYPE, Item::Typed(TYPE_INT_DEC, flags)));
                if min.cast_signed() != i32::MIN {
                    map.entries.push((ATTR_MIN, Item::Typed(TYPE_INT_DEC, min)));
                }
                if max.cast_signed() != i32::MAX {
                    map.entries.push((ATTR_MAX, Item::Typed(TYPE_INT_DEC, max)));
                }
                for symbol in repeated(attr, 4, |f| f) {
                    let symbol = symbol?;
                    let key = key_of(message(symbol.clone(), 3)?)?;
                    let value = (int(symbol.clone(), 4)? & 0xffff_ffff) as u32;
                    let kind = match (int(symbol, 5)? & 0xff) as u8 {
                        0 => TYPE_INT_DEC,
                        kind => kind,
                    };
                    map.entries.push((key, Item::Typed(kind, value)));
                }
            }
            Some((2, style)) => {
                map.style = true;
                map.parent = message(style.clone(), 1)?
                    .map(|p| key_of(Some(p)))
                    .transpose()?;
                for entry in repeated(style, 3, |f| f) {
                    let entry = entry?;
                    let key = key_of(message(entry.clone(), 3)?)?;
                    map.entries.push((key, Item::at(entry, 4, pool, config)?));
                }
            }
            Some((3, styleable)) => {
                for entry in repeated(styleable, 1, |f| f) {
                    let key = key_of(message(entry?, 3)?)?;
                    map.entries.push((key, Item::Typed(0, 0)));
                }
            }
            Some((4, array)) => {
                for (i, element) in (0u32..).zip(repeated(array, 1, |f| f)) {
                    let key = ATTR_MIN.checked_add(i).ok_or(Error::LimitExceeded {
                        what: "resource table array elements",
                        limit: u64::from(u32::MAX),
                    })?;
                    map.entries
                        .push((key, Item::at(element?, 3, pool, config)?));
                }
            }
            Some((5, plural)) => {
                let mut forms: [Option<Item>; 6] = [None; 6];
                for entry in repeated(plural, 1, |f| f) {
                    let entry = entry?;
                    let arity = usize::try_from(int(entry.clone(), 3)?)
                        .ok()
                        .filter(|&a| a < 5)
                        .unwrap_or(5);
                    let item = Item::at(entry, 4, pool, config)?;
                    if let Some(form) = forms.get_mut(arity)
                        && let Some(replaced) = form.replace(item)
                    {
                        pool.release(replaced);
                    }
                }
                for (key, form) in PLURAL_KEYS.into_iter().zip(forms) {
                    if let Some(item) = form {
                        map.entries.push((key, item));
                    }
                }
            }
            Some(_) => {}
            None => {
                return Err(Error::NotFound {
                    what: "resource table compound value",
                });
            }
        }
        Ok(map)
    }
}

/// A value in one configuration and product.
#[derive(Debug)]
struct ConfigValue<'a> {
    /// The configuration.
    config: Config,
    /// The product.
    product: &'a str,
    /// The value.
    value: Value,
}

/// An entry of the view.
#[derive(Debug, Clone)]
struct Entry<'a> {
    /// Its name.
    name: &'a str,
    /// Whether it is public.
    public: bool,
    /// Whether its visibility is a staged API's.
    staged_api: bool,
    /// The staged id it is also known by.
    staged: Option<u32>,
    /// Its overlayable group and policy flags.
    overlayable: Option<(usize, u32)>,
    /// Its values, by index into the table's.
    values: usize,
}

/// An overlayable group of the table.
#[derive(Debug)]
struct Group<'a> {
    /// Its name.
    name: &'a str,
    /// Its actor.
    actor: &'a str,
    /// Its source, as encoded.
    source: &'a [u8],
}

/// The entries of one type of the view, by id then name.
type Entries<'a> = BTreeMap<(u16, &'a str), Entry<'a>>;

/// The types of one package of the view, by id then name.
type Types<'a> = BTreeMap<(u8, &'a str), Entries<'a>>;

/// A protobuf table as aapt2's partitioned view holds it.
#[derive(Debug)]
pub struct Table<'a> {
    /// The packages, by id then name.
    packages: BTreeMap<(u8, &'a str), Types<'a>>,
    /// The values of each entry.
    values: Vec<Vec<ConfigValue<'a>>>,
    /// The value pool.
    pool: Pool<'a>,
    /// The shared libraries the table names, by package id.
    libraries: BTreeMap<u32, &'a str>,
    /// The overlayable groups.
    groups: Vec<Group<'a>>,
}

impl<'a> Table<'a> {
    /// Reads a `ResourceTable` message into the view, bounding accumulated
    /// entries and overlayable groups against `limits`.
    pub fn read(fields: Fields<'a>, limits: &Limits) -> Result<Self> {
        let mut table = Table {
            packages: BTreeMap::new(),
            values: Vec::new(),
            pool: Pool::default(),
            libraries: BTreeMap::new(),
            groups: Vec::new(),
        };
        let mut budget = 0_u64;
        for reference in repeated(fields.clone(), 5, |f| f) {
            let reference = reference?;
            let id = id_of(reference.clone())?;
            let name = text(reference, 2)?.unwrap_or("");
            table.libraries.entry(id).or_insert(name);
        }
        for group in repeated(fields.clone(), 3, |f| f) {
            if table.groups.len() >= limits.table_items as usize {
                return Err(Error::LimitExceeded {
                    what: "table_items",
                    limit: u64::from(limits.table_items),
                });
            }
            let group = group?;
            table.groups.push(Group {
                name: text(group.clone(), 1)?.unwrap_or(""),
                actor: text(group.clone(), 3)?.unwrap_or(""),
                source: last(group, 2)?.and_then(|f| f.as_bytes()).unwrap_or(&[]),
            });
        }
        for package in repeated(fields, 2, |f| f) {
            table.read_package(package?, limits, &mut budget)?;
        }
        Ok(table)
    }

    /// Reads a `Package` message into the view.
    fn read_package(
        &mut self,
        package: Fields<'a>,
        limits: &Limits,
        budget: &mut u64,
    ) -> Result<()> {
        let package_id = (id_of(package.clone())? & 0xff) as u8;
        let package_name = text(package.clone(), 2)?.unwrap_or("");
        for kind in repeated(package, 3, |f| f) {
            let kind = kind?;
            let type_id = (id_of(kind.clone())? & 0xff) as u8;
            let type_name = text(kind.clone(), 2)?.unwrap_or("");
            for entry in repeated(kind, 3, |f| f) {
                let entry = entry?;
                let entry_id = (id_of(entry.clone())? & 0xffff) as u16;
                if package_id == 0 && type_id == 0 && entry_id == 0 {
                    return Err(Error::NotFound {
                        what: "resource table entry id",
                    });
                }
                let (public, staged_api) = match message(entry.clone(), 3)? {
                    Some(v) => (int(v.clone(), 1)? == 2, int(v, 4)? != 0),
                    None => (false, false),
                };
                let overlayable = message(entry.clone(), 5)?
                    .map(|item| self.overlayable(item))
                    .transpose()?;
                let staged = message(entry.clone(), 7)?
                    .map(|s| int(s, 2).map(|id| (id & 0xffff_ffff) as u32))
                    .transpose()?;
                let mut values = self.config_values(entry.clone(), 6, limits, budget)?;
                let key = |v: &ConfigValue<'_>, w: &ConfigValue<'_>| {
                    v.config
                        .compare(&w.config)
                        .then_with(|| v.product.cmp(w.product))
                };
                values.sort_by(key);
                if values
                    .windows(2)
                    .any(|w| matches!(w, [a, b] if key(a, b) == Ordering::Equal))
                {
                    return Err(Error::Unsupported {
                        what: "duplicate configuration in resource table",
                        value: u64::from(entry_id),
                    });
                }
                // Values disabled by a feature flag are not written; their
                // strings stay in the pool.
                self.config_values(entry.clone(), 8, limits, budget)?;
                let index = self.values.len();
                self.values.push(values);
                let item = Entry {
                    name: text(entry, 2)?.unwrap_or(""),
                    public,
                    staged_api,
                    staged,
                    overlayable,
                    values: index,
                };
                self.insert(
                    (package_id, package_name),
                    (type_id, type_name),
                    entry_id,
                    item.clone(),
                );
                if let Some(alias) = staged {
                    let [package_id, type_id, high, low] = alias.to_be_bytes();
                    self.insert(
                        (package_id, package_name),
                        (type_id, type_name),
                        u16::from_be_bytes([high, low]),
                        Entry {
                            staged: None,
                            ..item
                        },
                    );
                }
            }
        }
        Ok(())
    }

    /// Adds `entry` to the view unless an entry of its id and name is there
    /// (`InsertEntryIntoTableView`).
    fn insert(&mut self, package: (u8, &'a str), kind: (u8, &'a str), id: u16, entry: Entry<'a>) {
        self.packages
            .entry(package)
            .or_default()
            .entry(kind)
            .or_default()
            .entry((id, entry.name))
            .or_insert(entry);
    }

    /// Reads an `OverlayableItem` message: its group and policy flags.
    fn overlayable(&self, item: Fields<'a>) -> Result<(usize, u32)> {
        let index = int(item.clone(), 4)?;
        let group = usize::try_from(index)
            .ok()
            .filter(|&g| g < self.groups.len())
            .ok_or(Error::BadIndex {
                what: "overlayable_idx",
                index: (index & 0xffff_ffff) as u32,
                count: u32::try_from(self.groups.len()).unwrap_or(u32::MAX),
            })?;
        let mut policies = 0;
        for field in item {
            let field = field?;
            if field.number != 3 {
                continue;
            }
            let mut values = Vec::new();
            match (field.as_u64(), field.as_bytes()) {
                (Some(v), _) => values.push(v),
                (None, Some(packed)) => {
                    let mut at = 0;
                    while at < packed.len() {
                        let (v, next) = varint(packed, at, packed.len())?;
                        values.push(v);
                        at = next;
                    }
                }
                (None, None) => {}
            }
            for v in values {
                let flag = usize::try_from(v)
                    .ok()
                    .and_then(|v| v.checked_sub(1))
                    .and_then(|i| POLICIES.get(i))
                    .ok_or(Error::Unsupported {
                        what: "overlayable policy",
                        value: v,
                    })?;
                policies |= flag;
            }
        }
        Ok((group, policies))
    }

    /// Reads the `ConfigValue` messages at field `number` of an entry, their
    /// strings added to the pool.
    fn config_values(
        &mut self,
        entry: Fields<'a>,
        number: u32,
        limits: &Limits,
        budget: &mut u64,
    ) -> Result<Vec<ConfigValue<'a>>> {
        let mut values = Vec::new();
        for value in repeated(entry, number, |f| f) {
            *budget = budget.saturating_add(MIN_VALUE_BYTES);
            if *budget > limits.inflate_bytes {
                return Err(Error::LimitExceeded {
                    what: "inflate_bytes",
                    limit: limits.inflate_bytes,
                });
            }
            let value = value?;
            let (config, product) = match message(value.clone(), 1)? {
                Some(c) => (configuration(c.clone())?, text(c, 25)?.unwrap_or("")),
                None => (Config::default(), ""),
            };
            let body = message(value, 2)?.unwrap_or(Fields::new(&[], 0, 0));
            values.push(ConfigValue {
                config,
                product,
                value: Value::read(body, &mut self.pool, config)?,
            });
        }
        Ok(values)
    }
}
