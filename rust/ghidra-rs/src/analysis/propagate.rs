//! Constant Propagation (ConstantPropagationAnalyzer): the fold's walks of whole functions.

use super::{Analysis, Flow, Fold, Image, Ins, Refs};
use crate::sleigh::Sleigh;
use std::collections::HashSet;

/// The threads to walk on: `GHIDRA_RS_THREADS`, else one a core.
pub(super) fn threads() -> usize {
    std::env::var("GHIDRA_RS_THREADS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()))
        .max(1)
}

impl Analysis {
    // lean: the walk below stays for ARM, MIPS, PowerPC and RISC-V, whose Java analyzers override
    // hooks that are not ported. Upgrade: an `Evaluator` for each, then this walk goes
    /// Constant Propagation where the analyzer of the processor is ported (constprop.rs): it runs in
    /// the queue of `run`, so only the instructions no walk had are left, those of a store's edits.
    /// Else this older stand-in, over the whole program.
    ///
    /// Ghidra's ConstantPropagationAnalyzer: `SymbolicPropogator.flowConstants` from every
    /// function entry over its body, with the registers of the entry as symbols. Each path
    /// keeps its own state: a conditional branch goes on with the fallthrough and saves a
    /// copy for its target (taken later, last saved first), and a flow into code already
    /// visited runs on for at most 16 instructions or up to a call, as Ghidra's
    /// MAX_EXTRA_INSTRUCTION_FLOW (Ghidra does not merge the states where flows join; the
    /// first flow to reach code decides its values). A jump to another function is a tail
    /// call and ends the path. The references, code constants and computed targets of the
    /// instructions of a body are then the ones these walks find (all of them, where several
    /// walks or functions visit an instruction), in place of the local fold's.
    pub fn propagate(&mut self, img: &Image, sl: &Sleigh) {
        if self.conventions.is_some() {
            let funcs = self.funcs.clone();
            let (mut owner, mut log) = (self.listing(img), self.not_walked());
            self.walk_new(img, sl, &mut sl.new_parse(), &mut owner, &mut Refs::default(), &mut log, 0);
            self.funcs = funcs;
            return;
        }
        let n = threads();
        let funcs: Vec<u64> = self.funcs.iter().copied().filter(|f| self.bodies.contains_key(f)).collect();
        // merged in function order, so the result does not depend on the thread count. The
        // walks run a chunk of functions at a time and each chunk is merged before the next, so
        // the decodes of all functions are never held at once (on Hatred they were about 6 GB).
        // They are merged into the instructions in place: a walk reads only their length and
        // flow, which the merge leaves (on Hatred a separate map of merged copies was most of
        // the peak). An instruction a walk reaches gets the walks' references in place of its
        // own; one no walk reaches keeps its own.
        let mut reached = vec![false; (self.code_hi - self.code_lo) as usize];
        for funcs in funcs.chunks(1 << 14) {
            let this = &*self;
            let found: Vec<Vec<Vec<(u64, Ins)>>> = std::thread::scope(|s| {
                let hs: Vec<_> = (0..n)
                    .map(|t| {
                        s.spawn(move || {
                            let mut p = sl.new_parse();
                            funcs
                                .iter()
                                .skip(t)
                                .step_by(n)
                                .map(|&f| this.flow_constants(img, sl, &mut p, f))
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                hs.into_iter().map(|h| h.join().unwrap()).collect()
            });
            for i in 0..funcs.len() {
                for (a, d) in &found[i % n][i / n] {
                    let m = self.insns.get_mut(a).unwrap();
                    if !std::mem::replace(&mut reached[(a - self.code_lo) as usize], true) {
                        (m.refs, m.rw, m.code_imms, m.computed) = (Vec::new(), Vec::new(), Vec::new(), None);
                        m.load = 0;
                    }
                    for &r in &d.refs {
                        if !m.refs.contains(&r) {
                            m.refs.push(r);
                        }
                    }
                    for &r in &d.rw {
                        if !m.rw.contains(&r) {
                            m.rw.push(r);
                        }
                    }
                    for &c in &d.code_imms {
                        if !m.code_imms.contains(&c) {
                            m.code_imms.push(c);
                        }
                    }
                    m.computed = m.computed.or(d.computed);
                    m.load = m.load.max(d.load);
                    if img.lang.const_analyzer && d.flow == Flow::CallInd {
                        self.computed_calls.extend(d.computed.filter(|t| t % 4 == 0));
                    }
                }
            }
        }
    }

    /// One function's walk for `propagate`: every decode of an instruction of the body, with
    /// the state the walk brought there.
    fn flow_constants(&self, img: &Image, sl: &Sleigh, p: &mut crate::sleigh::Parse, f: u64) -> Vec<(u64, Ins)> {
        self.flow_walk(img, sl, p, f, false, &mut |_, _| {})
    }

    /// The walk of `flow_constants`; `visit` sees each instruction's address and the state
    /// after it. With `stack_and` (the Stack analyzer's walk), `AND ESP,mask` keeps ESP a stack
    /// address and every call fixup runs.
    // lean: the facts read stack slots and access sizes from this walk on every processor, x86 too.
    // Upgrade: NewFunctionStackAnalysisCmd as an `Evaluator`, and the sizes on `ConstRef`
    pub fn flow_walk(
        &self,
        img: &Image,
        sl: &Sleigh,
        p: &mut crate::sleigh::Parse,
        f: u64,
        stack_and: bool,
        visit: &mut dyn FnMut(u64, &Fold),
    ) -> Vec<(u64, Ins)> {
        const MAX_EXTRA_INSTRUCTION_FLOW: u32 = 16;
        let body = &self.bodies[&f];
        let (mut out, mut visited, mut edges) = (Vec::new(), HashSet::new(), HashSet::new());
        // (destination, source, state, instructions run since hitting visited code)
        let mut stack = vec![(f, f, Fold { whole: true, stack_and, ..Fold::default() }, None::<u32>)];
        while let Some((mut a, src, mut fold, mut extra)) = stack.pop() {
            if !edges.insert((a, src)) {
                continue; // already flowed here from there
            }
            if visited.contains(&a) {
                extra = extra.or(Some(0));
            }
            let mut popped = true;
            while body.binary_search(&a).is_ok() {
                let Some(ins) = self.insns.get(&a) else { break };
                if !visited.contains(&a) {
                    extra = None;
                }
                let pre = ins.inner.then(|| fold.clone());
                let Some(d) = self.decode(img, sl, p, a, &mut fold) else { break };
                visit(a, &fold);
                let computed = d.computed;
                out.push((a, d));
                // a CBRANCH to the next instruction (CMOVcc) whose condition is not known true:
                // applyPcode saves the state at the CBRANCH as a flow to the next instruction
                // (SymbolicPropogator.java:1239-1247) and goes on; that flow, taken later, runs
                // through code already visited, so up to MAX_EXTRA_INSTRUCTION_FLOW again
                // ponytail: a condition the fold knows true (Java takes the branch first, the
                // rest of the instruction later) is not modelled; nor REP's branch to its start
                if let (Some(mut at), Some(k)) = (pre, fold.to_next) {
                    if self.decode_ops(img, sl, p, a, &mut at, k).is_some() {
                        stack.push((a + ins.len as u64, a, at, extra));
                    }
                }
                let call = matches!(ins.flow, Flow::Call | Flow::CallInd);
                if !popped && !visited.insert(a) {
                    let e = extra.map_or(0, |e| e + 1);
                    extra = Some(e);
                    if e >= MAX_EXTRA_INSTRUCTION_FLOW || call {
                        break;
                    }
                }
                visited.insert(a);
                popped = false;
                match ins.flow {
                    Flow::CondJump => stack.extend(ins.target.map(|t| (t, a, fold.clone(), extra))),
                    Flow::Jump => {
                        stack.extend(
                            ins.target.filter(|t| !self.funcs.contains(t)).map(|t| (t, a, fold.clone(), extra)),
                        );
                        break;
                    }
                    Flow::JumpInd => {
                        let cases = self.tables.get(&a).cloned().unwrap_or_default();
                        let fold = Fold { via_table: true, ..fold.clone() };
                        stack.extend(cases.into_iter().chain(computed).map(|t| (t, a, fold.clone(), extra)));
                        break;
                    }
                    Flow::Return => break,
                    // getFallThrough: null under a CALL_RETURN override
                    Flow::Call | Flow::CallInd if self.call_return(a, ins) => break,
                    _ => {}
                }
                a += ins.len as u64;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use crate::analysis::{Analysis, Image, Section};
    use crate::sleigh::Sleigh;

    /// The Stack analyzer's walk does not read a function pointer from writable memory far away, so
    /// it loses ESP at the call; it reads one from read-only memory, and Constant Propagation's
    /// walk both.
    #[test]
    fn stack_walk_distrusts_far_writable_memory() {
        let mut code = vec![
            0x6a, 0x01, // 401000 PUSH 1
            0xa1, 0x00, 0x30, 0x40, 0x00, // 401002 MOV EAX,[0x403000]
            0xff, 0xd0, // 401007 CALL EAX
            0x90, // 401009 NOP
            0xc3, // 40100a RET
        ];
        code.resize(0x20, 0);
        code.extend([0xc2, 0x04, 0x00]); // 401020 RET 0x4
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        for (readonly, stack_and, want) in [(false, true, None), (true, true, Some(0)), (false, false, Some(0))] {
            let section = |name: &str, exec, readonly, addr, data| Section {
                name: name.into(),
                exec,
                readonly,
                zero_tail: 0,
                addr,
                data,
            };
            let data = 0x401020u32.to_le_bytes().to_vec();
            let sections = vec![
                section(".text", true, true, 0x401000, code.clone()),
                section(".data", false, readonly, 0x403000, data),
            ];
            let img = Image { sections, ..Image::default() };
            let an = Analysis::run(&img, &sl, &[0x401000, 0x401020], true).unwrap();
            let mut esp = None;
            an.flow_walk(&img, &sl, &mut sl.new_parse(), 0x401000, stack_and, &mut |a, fold| {
                if a == 0x401009 {
                    esp = fold.stack_offset(an.reg_space, an.sp, 4, an.sp);
                }
            });
            assert_eq!(esp, want, "read-only {readonly}, the stack's walk {stack_and}");
        }
    }

    /// A call of a marked function that kept its fallthrough (`fallthru`), or has the override NONE,
    /// is walked past.
    #[test]
    fn the_walk_goes_past_a_call_that_falls_through() {
        let mut code = vec![0xe8, 0x1b, 0x00, 0x00, 0x00, 0x90, 0xc3]; // 401000 CALL 0x401020; NOP; RET
        code.resize(0x20, 0);
        code.push(0xc3); // 401020 RET
        let text =
            Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: code };
        let img = Image { sections: vec![text], ..Image::default() };
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let base = Analysis::run(&img, &sl, &[0x401000, 0x401020], true).unwrap();
        for (fallthru, over, want) in [(false, None, false), (true, None, true), (false, Some(false), true)] {
            let mut an = base.clone();
            an.noreturn.insert(0x401020);
            an.fallthru.extend(fallthru.then_some(0x401000));
            an.overrides.extend(over.map(|o| (0x401000, o)));
            let out = an.flow_walk(&img, &sl, &mut sl.new_parse(), 0x401000, false, &mut |_, _| {});
            assert_eq!(out.iter().any(|o| o.0 == 0x401005), want, "{fallthru} {over:?}");
        }
    }
}
