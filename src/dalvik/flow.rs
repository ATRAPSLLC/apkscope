//! Control flow facts of an instruction.
//!
//! [`Instruction::flow`] gives the kind of transfer and the two properties a
//! lifter needs to build blocks: whether the instruction can throw and
//! whether it can fall through. [`CodeItem::successors`] lists the offsets
//! control can reach next, switch targets included, and
//! [`CodeItem::handlers_covering`] the try items covering an offset. No basic
//! block type lives here: blocks need try-boundary splitting and handler
//! entries, which the caller decides.
//!
//! Source: the flags of `art/libdexfile/dex/dex_instruction_list.h`
//! (`kContinue`, `kThrow`, `kBranch`, `kSwitch`, `kReturn`), carried by the
//! opcode table ([`opcode`](super::opcode)).

use crate::{
    dex::{code::CodeItem, tries::TryItem},
    error::Result,
    table::TableIter,
};

use super::{
    Instruction, Operands,
    opcode::flag,
    payload::{Payload, payload},
};

/// The kind of control transfer of an instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlowKind {
    /// Continues with the next instruction only.
    Next,
    /// An unconditional branch (`goto`).
    Goto,
    /// A conditional branch (`if-*`): the target or the next instruction.
    If,
    /// A switch: a case target or the next instruction.
    Switch,
    /// Returns from the method.
    Return,
    /// Throws (`throw`).
    Throw,
    /// A payload pseudo-instruction: not code.
    Payload,
    /// An unused opcode: the verifier rejects it where reachable.
    Unused,
}

/// The flow facts of an instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Flow {
    /// The kind of transfer.
    pub kind: FlowKind,
    /// Whether the instruction can throw.
    pub can_throw: bool,
    /// Whether control can continue with the next instruction.
    pub can_continue: bool,
}

impl Instruction {
    /// Returns the instruction's flow facts.
    pub fn flow(&self) -> Flow {
        let flags = self.opcode.flags();
        let has = |f: u8| flags & f != 0;
        let kind = if matches!(self.operands, Operands::Payload { .. }) {
            FlowKind::Payload
        } else if self.opcode.is_unused() {
            FlowKind::Unused
        } else if has(flag::RETURN) {
            FlowKind::Return
        } else if has(flag::SWITCH) {
            FlowKind::Switch
        } else if has(flag::BRANCH) && has(flag::UNCONDITIONAL) {
            FlowKind::Goto
        } else if has(flag::BRANCH) {
            FlowKind::If
        } else if !has(flag::CONTINUE) && has(flag::THROW) {
            FlowKind::Throw
        } else {
            FlowKind::Next
        };
        let payload = kind == FlowKind::Payload;
        Flow {
            kind,
            can_throw: !payload && has(flag::THROW),
            can_continue: !payload && has(flag::CONTINUE),
        }
    }
}

/// The offsets control can reach after an instruction (exception edges not
/// included): the next instruction first when control can continue, then the
/// branch target or each switch case in payload order. Offsets are absolute
/// code units and may lie outside the method in a malformed file.
#[derive(Debug, Clone)]
pub struct Successors<'a> {
    /// The fall-through offset, yielded first.
    next: Option<i64>,
    /// The branch target.
    branch: Option<i64>,
    /// The switch payload and the switch's offset.
    switch: Option<(Payload<'a>, i64)>,
    /// Position in the switch targets.
    case: usize,
}

impl Iterator for Successors<'_> {
    type Item = i64;

    fn next(&mut self) -> Option<i64> {
        if let Some(n) = self.next.take() {
            return Some(n);
        }
        if let Some(b) = self.branch.take() {
            return Some(b);
        }
        let (p, base) = self.switch?;
        let rel = match p {
            Payload::PackedSwitch(s) => s.targets().nth(self.case),
            Payload::SparseSwitch(s) => s.targets().nth(self.case),
            Payload::FillArrayData(_) => None,
        }?;
        self.case = self.case.saturating_add(1);
        Some(base.saturating_add(i64::from(rel)))
    }
}

impl<'a> CodeItem<'a> {
    /// Returns the successors of `insn` (see [`Successors`]).
    ///
    /// # Errors
    ///
    /// The errors of reading a switch's payload.
    pub fn successors(&self, insn: &Instruction) -> Result<Successors<'a>> {
        let flow = insn.flow();
        let switch = if flow.kind == FlowKind::Switch {
            Some((payload(self.insns(), insn)?, i64::from(insn.offset)))
        } else {
            None
        };
        Ok(Successors {
            next: flow.can_continue.then(|| i64::from(insn.next_offset())),
            branch: matches!(flow.kind, FlowKind::Goto | FlowKind::If)
                .then(|| insn.branch_target())
                .flatten(),
            switch,
            case: 0,
        })
    }

    /// Returns the try items covering code unit `offset`, in table order
    /// (the order ART searches them).
    pub fn handlers_covering(&self, offset: u32) -> impl Iterator<Item = TryItem<'a>> + 'a {
        let tries: TableIter<'a, TryItem<'a>> = self.tries().iter();
        tries.filter(move |t| {
            u64::from(t.start_addr()) <= u64::from(offset) && u64::from(offset) < t.end_addr()
        })
    }
}
