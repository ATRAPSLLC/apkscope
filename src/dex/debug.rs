//! Debug information: `debug_info_item`.
//!
//! The item starts with the first line number and the parameter names, then a
//! byte-coded state machine that emits positions (address to line) and the
//! live ranges of local variables.
//!
//! Source: `art/libdexfile/dex/dex_file.h` (`DBG_*` opcodes,
//! `DBG_LINE_BASE`, `DBG_LINE_RANGE`), `dex_file-inl.h`
//! (`DecodeDebugInfoParameterNames`, `DecodeDebugPositionInfo`,
//! `DecodeDebugLocalInfo`). Line and address arithmetic wraps as ART's
//! unsigned arithmetic does.

use core::iter::FusedIterator;

use crate::{
    blob::Blob,
    error::{Error, Result},
    leb,
};

use super::ids::{StringIdx, TypeIdx};

/// `DBG_END_SEQUENCE`.
const END_SEQUENCE: u8 = 0x00;
/// `DBG_ADVANCE_PC`.
const ADVANCE_PC: u8 = 0x01;
/// `DBG_ADVANCE_LINE`.
const ADVANCE_LINE: u8 = 0x02;
/// `DBG_START_LOCAL`.
const START_LOCAL: u8 = 0x03;
/// `DBG_START_LOCAL_EXTENDED`.
const START_LOCAL_EXTENDED: u8 = 0x04;
/// `DBG_END_LOCAL`.
const END_LOCAL: u8 = 0x05;
/// `DBG_RESTART_LOCAL`.
const RESTART_LOCAL: u8 = 0x06;
/// `DBG_SET_PROLOGUE_END`.
const SET_PROLOGUE_END: u8 = 0x07;
/// `DBG_SET_EPILOGUE_BEGIN`.
const SET_EPILOGUE_BEGIN: u8 = 0x08;
/// `DBG_SET_FILE`.
const SET_FILE: u8 = 0x09;
/// `DBG_FIRST_SPECIAL`.
const FIRST_SPECIAL: u8 = 0x0a;
/// `DBG_LINE_BASE`.
const LINE_BASE: i32 = -4;
/// `DBG_LINE_RANGE`.
const LINE_RANGE: u8 = 15;

/// Returns `None` for the `uleb128p1` "no index" value (-1), else the index.
fn p1_index(value: i32) -> Option<u32> {
    (value != -1).then_some(value as u32)
}

/// A `debug_info_item`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DebugInfo<'a> {
    /// The data.
    data: Blob<&'a [u8]>,
    /// Offset of the item.
    offset: usize,
    /// The initial line number.
    line_start: u32,
    /// The declared number of parameter names.
    parameters_size: u32,
    /// Offset of the first parameter name.
    parameters: usize,
}

impl<'a> DebugInfo<'a> {
    /// Returns the debug info at `offset` of `data`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if the line start
    /// or the parameter count does not fit.
    pub fn parse(data: &'a [u8], offset: usize) -> Result<Self> {
        let line = leb::uleb128(data, offset, "dex debug_info_item.line_start")?;
        let at = offset.saturating_add(line.len);
        let params = leb::uleb128(data, at, "dex debug_info_item.parameters_size")?;
        Ok(DebugInfo {
            data: Blob(data),
            offset,
            line_start: line.value,
            parameters_size: params.value,
            parameters: at.saturating_add(params.len),
        })
    }

    /// Returns the offset of the item.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the initial line number.
    pub fn line_start(&self) -> u32 {
        self.line_start
    }

    /// Returns the declared number of parameter names.
    pub fn parameters_size(&self) -> u32 {
        self.parameters_size
    }

    /// Returns the parameter names (`None` for a parameter without one).
    /// Fused after the first error.
    pub fn parameter_names(&self) -> ParameterNames<'a> {
        ParameterNames {
            data: self.data,
            pos: self.parameters,
            left: self.parameters_size,
            failed: false,
        }
    }

    /// Returns the state machine's events. If the parameter names cannot be
    /// read, the first item is that error.
    pub fn events(&self) -> DebugEvents<'a> {
        let mut names = self.parameter_names();
        let mut pending = None;
        for n in names.by_ref() {
            if let Err(e) = n {
                pending = Some(e);
            }
        }
        DebugEvents {
            data: self.data,
            pos: names.pos,
            address: 0,
            line: self.line_start,
            pending,
            done: false,
        }
    }

    /// Returns the position table: each address a line starts at, with the
    /// line and the file it is of, in the order the state machine emits
    /// them. A position is of the class's source file until a
    /// `DBG_SET_FILE` names another ([`PositionFile`]). Ends at the first
    /// error of the item, which is its last item.
    pub fn positions(&self) -> impl Iterator<Item = Result<Position>> + 'a {
        let mut file = PositionFile::OfClass;
        self.events().filter_map(move |event| match event {
            Ok(DebugEvent::Position { address, line }) => Some(Ok(Position {
                address,
                line,
                file,
            })),
            Ok(DebugEvent::SetFile { name, .. }) => {
                file = name.map_or(PositionFile::Unknown, PositionFile::Named);
                None
            }
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        })
    }

    /// Returns the offset just past the item.
    ///
    /// # Errors
    ///
    /// The first error of the item.
    pub fn end(&self) -> Result<usize> {
        let mut events = self.events();
        for e in events.by_ref() {
            e?;
        }
        Ok(events.pos)
    }
}

/// One entry of a method's position table ([`DebugInfo::positions`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    /// The address the line starts at, in code units.
    pub address: u32,
    /// The line.
    pub line: u32,
    /// The file the line is of.
    pub file: PositionFile,
}

/// The source file a [`Position`] is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PositionFile {
    /// The source file of the method's class (`class_def_item.source_file_idx`):
    /// every position before a `DBG_SET_FILE`.
    OfClass,
    /// The file a `DBG_SET_FILE` named.
    Named(StringIdx),
    /// A `DBG_SET_FILE` with no name: the file is not known.
    Unknown,
}

/// The parameter names of a [`DebugInfo`].
#[derive(Debug, Clone)]
pub struct ParameterNames<'a> {
    /// The data.
    data: Blob<&'a [u8]>,
    /// Offset of the next name.
    pos: usize,
    /// Names left.
    left: u32,
    /// Whether an error ended the stream.
    failed: bool,
}

impl Iterator for ParameterNames<'_> {
    type Item = Result<Option<StringIdx>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.left == 0 {
            return None;
        }
        self.left = self.left.saturating_sub(1);
        match leb::uleb128p1(self.data.0, self.pos, "dex debug_info_item.parameter_names") {
            Ok(v) => {
                self.pos = self.pos.saturating_add(v.len);
                Some(Ok(p1_index(v.value).map(StringIdx)))
            }
            Err(e) => {
                self.failed = true;
                Some(Err(e))
            }
        }
    }
}

impl FusedIterator for ParameterNames<'_> {}

/// One event of the debug state machine, with the address it happens at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebugEvent {
    /// A special opcode: a new position entry.
    Position {
        /// Address in code units.
        address: u32,
        /// Line number.
        line: u32,
    },
    /// `DBG_START_LOCAL` or `DBG_START_LOCAL_EXTENDED`.
    StartLocal {
        /// Address in code units.
        address: u32,
        /// The register as stored (ART truncates it to 16 bits).
        register: u32,
        /// The variable's name.
        name: Option<StringIdx>,
        /// The variable's type (ART reads the index as 16 bits).
        type_idx: Option<TypeIdx>,
        /// The generic signature, for the extended form.
        signature: Option<StringIdx>,
    },
    /// `DBG_END_LOCAL`.
    EndLocal {
        /// Address in code units.
        address: u32,
        /// The register as stored.
        register: u32,
    },
    /// `DBG_RESTART_LOCAL`.
    RestartLocal {
        /// Address in code units.
        address: u32,
        /// The register as stored.
        register: u32,
    },
    /// `DBG_SET_PROLOGUE_END`.
    PrologueEnd {
        /// Address in code units.
        address: u32,
    },
    /// `DBG_SET_EPILOGUE_BEGIN`.
    EpilogueBegin {
        /// Address in code units.
        address: u32,
    },
    /// `DBG_SET_FILE`.
    SetFile {
        /// Address in code units.
        address: u32,
        /// The source file name.
        name: Option<StringIdx>,
    },
}

/// The events of a [`DebugInfo`]. `DBG_ADVANCE_PC` and `DBG_ADVANCE_LINE`
/// change the state without an event; the stream ends at
/// `DBG_END_SEQUENCE`, and after the first error.
#[derive(Debug, Clone)]
pub struct DebugEvents<'a> {
    /// The data.
    data: Blob<&'a [u8]>,
    /// Offset of the next opcode.
    pos: usize,
    /// The current address.
    address: u32,
    /// The current line.
    line: u32,
    /// An error of the parameter names, yielded first.
    pending: Option<Error>,
    /// Whether the stream ended.
    done: bool,
}

impl DebugEvents<'_> {
    /// Reads a ULEB128 operand and moves past it.
    fn uleb(&mut self, what: &'static str) -> Result<u32> {
        let v = leb::uleb128(self.data.0, self.pos, what)?;
        self.pos = self.pos.saturating_add(v.len);
        Ok(v.value)
    }

    /// Reads a `uleb128p1` operand and moves past it.
    fn uleb_p1(&mut self, what: &'static str) -> Result<Option<u32>> {
        let v = leb::uleb128p1(self.data.0, self.pos, what)?;
        self.pos = self.pos.saturating_add(v.len);
        Ok(p1_index(v.value))
    }

    /// Reads opcodes until one yields an event or the sequence ends.
    fn step(&mut self) -> Result<Option<DebugEvent>> {
        loop {
            let op = *self.data.0.get(self.pos).ok_or(Error::Truncated {
                what: "dex debug_info_item opcode",
                offset: self.pos,
                needed: 1,
                available: 0,
            })?;
            self.pos = self.pos.saturating_add(1);
            let address = self.address;
            match op {
                END_SEQUENCE => return Ok(None),
                ADVANCE_PC => {
                    let d = self.uleb("dex DBG_ADVANCE_PC")?;
                    self.address = self.address.wrapping_add(d);
                }
                ADVANCE_LINE => {
                    let v = leb::sleb128(self.data.0, self.pos, "dex DBG_ADVANCE_LINE")?;
                    self.pos = self.pos.saturating_add(v.len);
                    self.line = self.line.wrapping_add_signed(v.value);
                }
                START_LOCAL | START_LOCAL_EXTENDED => {
                    let register = self.uleb("dex DBG_START_LOCAL register")?;
                    let name = self.uleb_p1("dex DBG_START_LOCAL name")?;
                    let ty = self.uleb_p1("dex DBG_START_LOCAL type")?;
                    let signature = if op == START_LOCAL_EXTENDED {
                        self.uleb_p1("dex DBG_START_LOCAL_EXTENDED signature")?
                    } else {
                        None
                    };
                    // ART reads the type as uint16_t; 0xffff is no index.
                    let type_idx = ty.map(|t| t & 0xffff).filter(|&t| t != 0xffff).map(TypeIdx);
                    return Ok(Some(DebugEvent::StartLocal {
                        address,
                        register,
                        name: name.map(StringIdx),
                        type_idx,
                        signature: signature.map(StringIdx),
                    }));
                }
                END_LOCAL => {
                    let register = self.uleb("dex DBG_END_LOCAL register")?;
                    return Ok(Some(DebugEvent::EndLocal { address, register }));
                }
                RESTART_LOCAL => {
                    let register = self.uleb("dex DBG_RESTART_LOCAL register")?;
                    return Ok(Some(DebugEvent::RestartLocal { address, register }));
                }
                SET_PROLOGUE_END => return Ok(Some(DebugEvent::PrologueEnd { address })),
                SET_EPILOGUE_BEGIN => return Ok(Some(DebugEvent::EpilogueBegin { address })),
                SET_FILE => {
                    let name = self.uleb_p1("dex DBG_SET_FILE name")?;
                    return Ok(Some(DebugEvent::SetFile {
                        address,
                        name: name.map(StringIdx),
                    }));
                }
                special => {
                    let adjusted = special.wrapping_sub(FIRST_SPECIAL);
                    self.address = self.address.wrapping_add(u32::from(adjusted / LINE_RANGE));
                    let delta = LINE_BASE.wrapping_add(i32::from(adjusted % LINE_RANGE));
                    self.line = self.line.wrapping_add_signed(delta);
                    return Ok(Some(DebugEvent::Position {
                        address: self.address,
                        line: self.line,
                    }));
                }
            }
        }
    }
}

impl Iterator for DebugEvents<'_> {
    type Item = Result<DebugEvent>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        if let Some(e) = self.pending.take() {
            self.done = true;
            return Some(Err(e));
        }
        match self.step() {
            Ok(Some(event)) => Some(Ok(event)),
            Ok(None) => {
                self.done = true;
                None
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

impl FusedIterator for DebugEvents<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_parameters_positions_and_locals() {
        let d = [
            10, // line_start
            2, 0, 4,    // two parameters: none, string 3
            0x07, // prologue end
            0x0e, // special: adjusted 4 -> line += 0, address += 0
            0x01, 3, // advance pc 3
            0x02, 0x7e, // advance line -2
            0x03, 2, 5, 6, // start local v2 name 4 type 5
            0x04, 1, 0, 0, 8,    // start local ext v1 no name no type signature 7
            0x1d, // special: adjusted 19 -> address += 1, line += 0
            0x05, 2, // end local v2
            0x06, 2,    // restart v2
            0x08, // epilogue
            0x09, 0, // set file none
            0x00, 0xaa,
        ];
        let info = DebugInfo::parse(&d, 0).unwrap();
        assert_eq!((info.line_start(), info.parameters_size()), (10, 2));
        let names: Vec<_> = info.parameter_names().map(|n| n.unwrap()).collect();
        assert_eq!(names, [None, Some(StringIdx(3))]);
        let events: Vec<_> = info.events().map(|e| e.unwrap()).collect();
        assert_eq!(
            events,
            [
                DebugEvent::PrologueEnd { address: 0 },
                DebugEvent::Position {
                    address: 0,
                    line: 10
                },
                DebugEvent::StartLocal {
                    address: 3,
                    register: 2,
                    name: Some(StringIdx(4)),
                    type_idx: Some(TypeIdx(5)),
                    signature: None
                },
                DebugEvent::StartLocal {
                    address: 3,
                    register: 1,
                    name: None,
                    type_idx: None,
                    signature: Some(StringIdx(7))
                },
                DebugEvent::Position {
                    address: 4,
                    line: 8
                },
                DebugEvent::EndLocal {
                    address: 4,
                    register: 2
                },
                DebugEvent::RestartLocal {
                    address: 4,
                    register: 2
                },
                DebugEvent::EpilogueBegin { address: 4 },
                DebugEvent::SetFile {
                    address: 4,
                    name: None
                },
            ]
        );
        assert_eq!(info.end().unwrap(), d.len() - 1);
    }

    /// The position table of an item: each position event with its line,
    /// of the class's file until a `DBG_SET_FILE` names one, then of that
    /// file, and of no known file after one names none.
    #[test]
    fn positions_carry_the_file_set_before_them() {
        let d = [
            5, 0,    // line_start 5, no parameters
            0x0e, // special: line 5, address 0
            0x09, 3,    // set file string 2
            0x1e, // special: address 1, line 6
            0x09, 0,    // set file none
            0x1e, // special: address 2, line 7
            0x00,
        ];
        let info = DebugInfo::parse(&d, 0).unwrap();
        let positions: Vec<Position> = info.positions().map(|p| p.unwrap()).collect();
        assert_eq!(
            positions,
            [
                Position {
                    address: 0,
                    line: 5,
                    file: PositionFile::OfClass
                },
                Position {
                    address: 1,
                    line: 6,
                    file: PositionFile::Named(StringIdx(2))
                },
                Position {
                    address: 2,
                    line: 7,
                    file: PositionFile::Unknown
                },
            ]
        );
    }

    #[test]
    fn line_arithmetic_wraps_like_art() {
        // line 0, special opcode 0x0a: line += -4.
        let d = [0, 0, 0x0a, 0x00];
        let info = DebugInfo::parse(&d, 0).unwrap();
        let e = info.events().next().unwrap().unwrap();
        assert_eq!(
            e,
            DebugEvent::Position {
                address: 0,
                line: u32::MAX - 3
            }
        );
    }

    #[test]
    fn truncation_ends_the_stream() {
        let d = [1, 1, 0];
        let info = DebugInfo::parse(&d, 0).unwrap();
        let mut ev = info.events();
        assert!(ev.next().unwrap().is_err());
        assert!(ev.next().is_none());
        let d = [1, 1, 0x80];
        let info = DebugInfo::parse(&d, 0).unwrap();
        let mut ev = info.events();
        assert!(ev.next().unwrap().is_err());
        assert!(ev.next().is_none());
        assert!(info.end().is_err());
        assert!(DebugInfo::parse(&[1], 0).is_err());
    }
}
