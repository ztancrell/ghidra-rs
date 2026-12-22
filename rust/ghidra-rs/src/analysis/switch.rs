//! Switch tables read from the bytes: x86's `JMP [reg*4 + table]`, the PIC switch of x86-64,
//! AArch64's and MIPS's.

use super::{Analysis, Image};

impl Analysis {
    /// A switch of the compilers of PSP games: `lw r,lo(x)` of a word of a table of code
    /// addresses, `x` a constant (`lui`, `addiu`) plus a register (`addu`), then `jr r`. The
    /// entry count is the `slti`/`sltiu flag,index,N` before it whose `beq flag,zero` leaves for
    /// the default case, less the `N` of one whose `bne flag,zero` does (a range that starts
    /// below 0), each moved by an `addiu index,index,-k` after it (`slti a1,a0,9; beq
    /// a1,zero,default; addiu a0,a0,-1`: 8 entries). Every case must be an aligned address of
    /// the jump's own section. `recent` is the straight-line history before the jump, `before`
    /// that of the first jump that reached its run (a comparison tree's branch: its test holds
    /// the other way).
    // lean: a pattern over the instruction words, as `switch_table` on x86. Java recovers the
    // tables with the decompiler (DecompilerSwitchAnalyzer); a `jr` this does not resolve is
    // counted (`mips_switch_misses`). Upgrade: the decompiler's jump-table recovery, once it
    // runs on MIPS (MIPS-4).
    pub(super) fn mips_switch_table(
        &self,
        img: &Image,
        at: u64,
        before: &[u64],
        recent: &[u64],
    ) -> Option<(u64, Vec<u64>)> {
        let sec = img.block_of(at)?;
        let jump = img.read_u32(at)?;
        // jr: SPECIAL, function 8
        if jump >> 26 != 0 || jump & 0x3f != 8 {
            return None;
        }
        // per register: a constant, a constant plus an unknown register, the address of a word loaded
        const NONE: (Option<u32>, Option<u32>, Option<u32>) = (None, None, None);
        let mut regs = [NONE; 32];
        // the last comparison: (flag register, index register, N), and the range it and the
        // branch on its flag leave the index register in: (register, first value, one past the
        // last), until the index is scaled (`sll x,index,2`)
        let mut cmp: Option<(usize, usize, u32)> = None;
        let mut bound: Option<(usize, Option<u32>, Option<u32>)> = None;
        let mut scaled = false;
        // the instructions in address order, with the way their branch was left: the last one
        // of `before` is the jump that reached this run
        let hist = &recent[recent.len().saturating_sub(16)..];
        let insns =
            before.iter().enumerate().map(|(i, &a)| (a, i + 1 == before.len())).chain(hist.iter().map(|&a| (a, false)));
        for (a, taken) in insns {
            let likely = matches!(img.read_u32(a)? >> 26, 20..=23);
            for d in (0..self.insns.get(&a).map_or(0, |i| i.len as u64)).step_by(4) {
                // a branch-likely runs its delay slot only when it is taken
                if d > 0 && likely && !taken {
                    continue;
                }
                let w = img.read_u32(a + d)?;
                let (op, rs, rt, rd) =
                    (w >> 26, (w >> 21 & 31) as usize, (w >> 16 & 31) as usize, (w >> 11 & 31) as usize);
                let imm = w as u16 as i16 as u32;
                // the register the instruction writes, where it is not the index moving along
                let mut wrote = None;
                match op {
                    // sll rd,index,2
                    0 if w & 0x3f == 0 && w >> 6 & 31 == 2 && bound.is_some_and(|b| b.0 == rt) => {
                        scaled = true;
                        regs[rd] = NONE;
                    }
                    // addu rd,rs,rt with one side a constant
                    0 if w & 0x7ff == 0x21 => {
                        regs[rd] = match (regs[rs].0, regs[rt].0) {
                            (Some(c), None) | (None, Some(c)) => (None, Some(c), None),
                            _ => NONE,
                        };
                        wrote = Some(rd);
                    }
                    0 => {
                        regs[rd] = NONE;
                        wrote = Some(rd);
                    }
                    // jal: the callee's registers
                    3 => {
                        regs = [NONE; 32];
                        if !scaled {
                            bound = None;
                        }
                    }
                    // addiu: a constant's low half, or the index moved (to another register too)
                    9 => {
                        regs[rt] = (regs[rs].0.map(|c| c.wrapping_add(imm)), None, None);
                        match bound.filter(|b| b.0 == rs && !scaled) {
                            Some(b) => {
                                bound = Some((rt, b.1.map(|n| n.wrapping_add(imm)), b.2.map(|n| n.wrapping_add(imm))))
                            }
                            None => wrote = Some(rt),
                        }
                    }
                    // slti, sltiu
                    10 | 11 => {
                        cmp = Some((rt, rs, imm));
                        regs[rt] = NONE;
                        wrote = (rt != rs).then_some(rt);
                    }
                    // beq, bne, beql, bnel on the flag of the comparison, against `zero`: index < N
                    // where beq falls through or bne is taken, index >= N otherwise
                    4 | 5 | 20 | 21 if rt == 0 && cmp.is_some_and(|c| c.0 == rs) && !scaled => {
                        let (_, index, n) = cmp.unwrap();
                        let b = bound.filter(|b| b.0 == index).unwrap_or((index, None, None));
                        bound =
                            Some(if (op & 1 == 0) != taken { (index, b.1, Some(n)) } else { (index, Some(n), b.2) });
                    }
                    // lui
                    15 => {
                        regs[rt] = (Some((w & 0xffff) << 16), None, None);
                        wrote = Some(rt);
                    }
                    // lw
                    35 => {
                        regs[rt] = (None, None, regs[rs].1.map(|c| c.wrapping_add(imm)));
                        wrote = Some(rt);
                    }
                    // branches and stores write no integer register
                    1 | 4..=7 | 20..=23 | 40..=43 | 46 => {}
                    _ => {
                        regs[rt] = NONE;
                        wrote = Some(rt);
                    }
                }
                // the index register overwritten before it was scaled: its range is gone
                if !scaled && wrote.is_some_and(|r| bound.is_some_and(|b| b.0 == r)) {
                    bound = None;
                }
                if wrote.is_some_and(|r| cmp.is_some_and(|c| c.1 == r)) {
                    cmp = None;
                }
            }
        }
        let table = u64::from(regs[(jump >> 21 & 31) as usize].2?);
        // the index starts at 0 without a lower bound (`sltiu`, or a `blez` before the `slti`)
        // and with one below 0 (a wider test of a comparison tree: the compiler takes the
        // lowest case off the index)
        let first = |b: Option<u32>| b.filter(|&n| (n as i32) > 0).unwrap_or(0);
        let n = bound.and_then(|b| Some(b.2?.wrapping_sub(first(b.1)))).filter(|n| (1..=1024).contains(n))?;
        let end = sec.addr + sec.data.len() as u64;
        let cases: Option<Vec<u64>> = (0..n)
            .map(|i| {
                img.read_u32(table.checked_add(4 * u64::from(i))?)
                    .map(u64::from)
                    .filter(|&t| t % 4 == 0 && t >= sec.addr && t < end)
            })
            .collect();
        Some((table, cases?))
    }

    /// A switch of GCC on AArch64: `ldrb`/`ldrh`/`ldr`/`ldrsw off, [table, index, UXTW #s]`,
    /// `adr base, label`, `add r, base, off, SXTB/SXTH/SXTW/UXTB/UXTH/UXTW #2`, `br r`: the
    /// table holds each case's distance from `label` in instructions. The table is the
    /// `adrp table, page; add table, table, #lo` before the load; the entry count is the
    /// `cmp index, #N` whose `b.hi` (or `b.ls`, where the jump was reached through it) comes
    /// right before, N + 1. Between that branch and the load only the table's `adrp` and `add`
    /// and a `bti` may stand. Every case must lie in the jump's own section. `hist` is the
    /// straight-line history before the jump, after that of the first jump that reached its
    /// run. Returns the table, the cases and the entry width; Err: the jump has the form, but
    /// its table or its bound was not found.
    // lean: a pattern over the instruction words, as `mips_switch_table`. Java recovers the
    // tables with the decompiler (DecompilerSwitchAnalyzer, at CODE_ANALYSIS on each function);
    // a switch this does not resolve (the table's address kept in another register or on the
    // stack, an index that is no plain `cmp`) is counted (`aarch64_switch_misses`). Upgrade:
    // the decompiler's jump-table recovery, once it runs on AArch64
    #[allow(clippy::type_complexity)]
    pub(super) fn aarch64_switch_table(
        &self,
        img: &Image,
        at: u64,
        hist: &[u64],
    ) -> Option<Result<(u64, Vec<u64>, u32), ()>> {
        let word = |a: u64| img.read_u32(a);
        let hist: Vec<u64> = hist.iter().copied().filter(|&h| h != at).collect();
        let [.., load_at, adr_at, add_at] = hist[..] else { return None };
        let (br, add, adr, load) = (word(at)?, word(add_at)?, word(adr_at)?, word(load_at)?);
        // add r, base, off, <extend> #2
        let (r, base, off) = (br >> 5 & 31, add >> 5 & 31, add >> 16 & 31);
        let extend = add >> 13 & 7;
        if br & 0xffff_fc1f != 0xd61f_0000
            || add & 0xffe0_1c00 != 0x8b20_0800
            || add & 31 != r
            || adr & 0x9f00_001f != 0x1000_0000 | base
        {
            return None;
        }
        let label = {
            let imm = i64::from((adr >> 5 & 0x7_ffff) << 2 | adr >> 29 & 3);
            adr_at.wrapping_add((imm << 43 >> 43) as u64)
        };
        // ldrb/ldrh/ldr/ldrsw off, [table, index, UXTW or LSL #s]
        let width = match load & 0xffe0_0c00 {
            0x3860_0800 => 1,
            0x7860_0800 => 2,
            0xb860_0800 | 0xb8a0_0800 => 4,
            _ => return None,
        };
        if load & 31 != off || !matches!(load >> 13 & 7, 2 | 3) {
            return None;
        }
        let (table_reg, index) = (load >> 5 & 31, load >> 16 & 31);
        let found = (|| {
            let mut k = hist.len() - 3;
            let (mut lo, mut table) = (None, None);
            // back over `bti`, and the table's `add` and `adrp`, to the bound's branch
            let branch = loop {
                k = k.checked_sub(1)?;
                let w = word(hist[k])?;
                if w & 0xffff_ff3f == 0xd503_241f {
                    continue;
                }
                if w & 0xffc0_0000 == 0x9100_0000 && w & 31 == table_reg && w >> 5 & 31 == table_reg && lo.is_none() {
                    lo = Some(w >> 10 & 0xfff);
                } else if w & 0x9f00_001f == 0x9000_0000 | table_reg && table.is_none() {
                    let imm = i64::from((w >> 5 & 0x7_ffff) << 2 | w >> 29 & 3);
                    let page = (hist[k] & !0xfff).wrapping_add(((imm << 43 >> 43) << 12) as u64);
                    table = Some(page.wrapping_add(u64::from(lo?)));
                } else {
                    break w;
                }
            };
            // b.hi or b.ls, after cmp index, #N
            let cmp = word(hist[k.checked_sub(1)?])?;
            if !matches!(branch & 0xff00_001f, 0x5400_0008 | 0x5400_0009)
                || cmp & 0x7fc0_001f != 0x7100_001f
                || cmp >> 5 & 31 != index
            {
                return None;
            }
            let (table, n) = (table?, (cmp >> 10 & 0xfff) + 1);
            let sec = img.block_of(at)?;
            let data = img.block_of(table)?;
            let mut cases = Vec::new();
            for i in 0..n {
                let o = (table - data.addr + u64::from(i * width)) as usize;
                let b = data.data.get(o..o + width as usize)?;
                let raw = b.iter().rev().fold(0u64, |v, &x| v << 8 | u64::from(x));
                let bits = match extend & 3 {
                    0 => 8,
                    1 => 16,
                    _ => 32,
                };
                let shift = 64 - bits.min(width * 8);
                // SXTB, SXTH, SXTW (4..=6) sign-extend; a load narrower than the extension
                // zero-extends first, but for `ldrsw`
                let signed = extend >= 4 && (bits <= width * 8 || load & 0xffe0_0c00 == 0xb8a0_0800);
                let v = if signed { ((raw << shift) as i64) >> shift } else { (raw << shift >> shift) as i64 };
                let t = label.wrapping_add((v * 4) as u64);
                if !t.is_multiple_of(4) || t < sec.addr || (t - sec.addr) as usize >= sec.data.len() {
                    return None;
                }
                cases.push(t);
            }
            Some((table, cases, width))
        })();
        Some(found.ok_or(()))
    }

    /// A PIC switch of GCC and clang on x86-64: `LEA base,[RIP + table]`, `MOVSXD r,dword ptr
    /// [base + index*4]`, `ADD r,base` (or `LEA r,[r + base]`), `JMP r`, the table holding 4-byte
    /// offsets from its own start. The entry count is the `CMP index,imm` before it, the index
    /// followed back through register moves. Every case must lie in the jump's own section.
    /// `hist` is the straight-line history before the jump, after that of the first jump that
    /// reached its run. Err: the jump has the form, but its table, its bound or a case was not
    /// found.
    // ponytail: a byte pattern, as `switch_table`. Java recovers these tables with the
    // decompiler (DecompilerSwitchAnalyzer.java:95-120, DecompilerSwitchAnalysisCmd); a jump of
    // this form the pattern does not resolve stays unresolved and is counted
    // (`pic_switch_misses`). Upgrade: the decompiler's jump-table recovery (decomp/jumptable.rs)
    // on the functions with an unresolved computed jump.
    pub(super) fn pic_switch_table(&self, img: &Image, at: u64, hist: &[u64]) -> Option<Result<(u64, Vec<u64>), ()>> {
        let bytes = |a: u64| img.block_of(a).map(|s| &s.data[(a - s.addr) as usize..]);
        fn rex(c: &[u8]) -> (u8, &[u8]) {
            match c.first() {
                Some(&x) if (0x40..0x50).contains(&x) => (x, &c[1..]),
                _ => (0, c),
            }
        }
        // `JMP reg`, after a NOTRACK prefix of `-fcf-protection`
        let j = bytes(at)?;
        let (jx, j) = rex(j.strip_prefix(&[0x3e]).unwrap_or(j));
        let jr = match j {
            [0xff, m, ..] if m & 0xf8 == 0xe0 => m & 7 | (jx & 1) << 3,
            _ => return None,
        };
        let [.., movsxd, sum] = hist else { return None };
        // the sum into the jump's register: `ADD jr,x` or `LEA jr,[x + y]`
        let (sx, s) = rex(bytes(*sum)?);
        let pair = match s {
            [0x01, m, ..] if sx & 8 != 0 && m & 0xc0 == 0xc0 && (m & 7 | (sx & 1) << 3) == jr => {
                (jr, (m >> 3) & 7 | (sx & 4) << 1)
            }
            [0x03, m, ..] if sx & 8 != 0 && m & 0xc0 == 0xc0 && ((m >> 3) & 7 | (sx & 4) << 1) == jr => {
                (jr, m & 7 | (sx & 1) << 3)
            }
            [0x8d, m, sib, ..]
                if sx & 8 != 0
                    && m & 0xc7 == 0x04
                    && sib & 0xc0 == 0
                    && sib & 7 != 5
                    && (sib >> 3) & 7 | (sx & 2) << 2 != 4
                    && ((m >> 3) & 7 | (sx & 4) << 1) == jr =>
            {
                (sib & 7 | (sx & 1) << 3, (sib >> 3) & 7 | (sx & 2) << 2)
            }
            _ => return None,
        };
        // `MOVSXD r,dword ptr [base + index*4]`; a base of RBP or R13 takes a zero 8-bit
        // displacement (`[r13 + rax*4 + 0]`, cpp3-clang 0x11a7e2)
        let (mx, m) = rex(bytes(*movsxd)?);
        let (dst, base, mut index) = match m {
            [0x63, m, sib, disp, ..]
                if mx & 8 != 0
                    && ((m & 0xc7 == 0x04 && sib & 7 != 5) || (m & 0xc7 == 0x44 && sib & 7 == 5 && *disp == 0))
                    && sib & 0xc0 == 0x80
                    && (sib >> 3) & 7 | (mx & 2) << 2 != 4 =>
            {
                ((m >> 3) & 7 | (mx & 4) << 1, sib & 7 | (mx & 1) << 3, (sib >> 3) & 7 | (mx & 2) << 2)
            }
            _ => return None,
        };
        if pair != (dst, base) && pair != (base, dst) {
            return None;
        }
        let (mut table, mut count) = (None, None);
        // the index came through `MOVZX r32,r8`: a byte compare bounds it
        let mut byte = false;
        // an instruction with a p-code branch inside lies between: the switch block has two
        // in-edges, where the decompiler's guard search stops (JumpBasic::analyzeGuards,
        // jumptable.cc; Hatred 0x3835ec1, a MINSS, which Java does not recover)
        let mut split = false;
        for &r in hist[..hist.len() - 2].iter().rev().take(12) {
            let Some(c) = bytes(r) else { continue };
            let (cx, c) = rex(c);
            let m1 = c.get(1).copied().unwrap_or(0);
            split |= count.is_none() && self.insns.get(&r).is_some_and(|i| i.inner);
            let (reg, rm) = ((m1 >> 3) & 7 | (cx & 4) << 1, m1 & 7 | (cx & 1) << 3);
            match c {
                [0x8d, m, d0, d1, d2, d3, ..] if table.is_none() && cx & 8 != 0 && m & 0xc7 == 0x05 && reg == base => {
                    let next = r + 6 + (cx != 0) as u64;
                    table = Some(next.wrapping_add(i32::from_le_bytes([*d0, *d1, *d2, *d3]) as u64));
                }
                _ if count.is_some() => {}
                // a register move renames the index
                [0x89, m, ..] if m & 0xc0 == 0xc0 && rm == index => index = reg,
                [0x8b, m, ..] if m & 0xc0 == 0xc0 && reg == index => index = rm,
                [0x0f, 0xb6, m, ..] if m & 0xc0 == 0xc0 && (m >> 3) & 7 | (cx & 4) << 1 == index => {
                    index = m & 7 | (cx & 1) << 3;
                    // without a REX prefix 4-7 are AH-BH
                    if index >= 4 && cx == 0 {
                        return Some(Err(()));
                    }
                    byte = true;
                }
                [0x3c, i, ..] if byte && index == 0 => count = Some(*i as usize + 1),
                [0x80, m, i, ..] if byte && m & 0xf8 == 0xf8 && rm == index => count = Some(*i as usize + 1),
                _ if byte => {}
                [0x83, m, i, ..] if m & 0xf8 == 0xf8 && rm == index => count = Some(*i as usize + 1),
                [0x81, m, i0, i1, i2, i3, ..] if m & 0xf8 == 0xf8 && rm == index => {
                    count = Some(u32::from_le_bytes([*i0, *i1, *i2, *i3]) as usize + 1)
                }
                [0x3d, i0, i1, i2, i3, ..] if index == 0 => {
                    count = Some(u32::from_le_bytes([*i0, *i1, *i2, *i3]) as usize + 1)
                }
                _ => {}
            }
            if table.is_some() && count.is_some() {
                break;
            }
        }
        let (Some(table), Some(count), false) = (table, count, split) else { return Some(Err(())) };
        let own = img.block_of(at)?.addr;
        let case = |i: usize| {
            let t = table.wrapping_add(img.read_u32(table.checked_add(4 * i as u64)?)? as i32 as u64);
            (self.is_code(img, t) && img.block_of(t).is_some_and(|s| s.addr == own)).then_some(t)
        };
        // 1024: `switch_table`'s cap
        Some(if count > 1024 {
            Err(())
        } else {
            (0..count).map(case).collect::<Option<Vec<u64>>>().map(|c| (table, c)).ok_or(())
        })
    }

    // `JMP dword ptr [reg*4 + table]`, bounded by a preceding `CMP reg,imm` when there is one,
    // possibly through a byte index table (`MOVZX reg,byte ptr [idx + bytetable]`). Cases must
    // lie in the jump's own section.
    pub(super) fn switch_table(&self, img: &Image, at: u64, recent: &[u64]) -> Option<(u64, Vec<u64>)> {
        let bytes = |a: u64| img.block_of(a).map(|s| &s.data[(a - s.addr) as usize..]);
        // x86-64: `JMP qword ptr [reg*8 + table]`; a REX prefix may come before it and before
        // the CMP or MOVZX (REX.X, REX.R and REX.B extend their registers)
        let w = img.ptr_size();
        fn split_rex(long: bool, c: &[u8]) -> (u8, &[u8]) {
            match c.first() {
                Some(&x) if long && (0x40..0x50).contains(&x) => (x, &c[1..]),
                _ => (0, c),
            }
        }
        let rex = |c| split_rex(w == 8, c);
        let (px, b) = rex(bytes(at)?);
        let b = b.get(..7)?;
        if b[0] != 0xff || b[1] != 0x24 || b[2] & 0xc7 != if w == 8 { 0xc5 } else { 0x85 } {
            return None;
        }
        let mut reg = (b[2] >> 3) & 7 | (px & 2) << 2; // the register the CMP bounds
        let disp = |b: &[u8]| {
            // x86-64 sign-extends it: a negative one is an address in the top 2 GiB (a kernel)
            let d = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            if w == 8 {
                d as i32 as u64
            } else {
                d.into()
            }
        };
        let table = disp(&b[3..]);
        let mut count = None;
        let mut index_table = None; // two-level switch: `MOVZX reg,byte ptr [r + bytetable]`
        for &r in recent.iter().rev().take(8) {
            let Some(c) = bytes(r) else { continue };
            let (cx, c) = rex(c);
            if let [0x0f, 0xb6, m, d @ ..] = c {
                // a negative disp32 of x86-64 is an index table only where the image has it: it
                // may be an offset from a pointer in the register
                let bt = d.get(..4).map(disp).filter(|&t| t <= u32::MAX.into() || img.block_of(t).is_some());
                if index_table.is_none()
                    && m & 0xc0 == 0x80
                    && m & 7 != 4
                    && ((m >> 3) & 7 | (cx & 4) << 1) == reg
                    && bt.is_some()
                {
                    index_table = bt;
                    reg = m & 7 | (cx & 1) << 3;
                    continue;
                }
            }
            // the CMP's ModRM names the low three bits, REX.B the fourth
            let (low, high) = (reg & 7, reg >> 3 == cx & 1);
            let imm = match c {
                [0x83, m, i, ..] if *m == 0xf8 | low && high => Some(*i as u32),
                [0x81, m, i0, i1, i2, i3, ..] if *m == 0xf8 | low && high => {
                    Some(u32::from_le_bytes([*i0, *i1, *i2, *i3]))
                }
                [0x3d, i0, i1, i2, i3, ..] if reg == 0 => Some(u32::from_le_bytes([*i0, *i1, *i2, *i3])),
                _ => None,
            };
            if let Some(n) = imm {
                count = Some(n as usize + 1);
                break;
            }
        }
        // The CMP bounds the byte table; the jump table has max(byte table) + 1 entries.
        if let (Some(bt), Some(n)) = (index_table, count) {
            let b = img.block_of(bt).map(|s| &s.data[(bt - s.addr) as usize..])?;
            count = Some(*b.get(..n.min(b.len()))?.iter().max()? as usize + 1);
        }
        let own = img.block_of(at)?.addr;
        let mut cases = Vec::new();
        for i in 0..count.unwrap_or(1024).min(1024) {
            match img.read_ptr(table.wrapping_add(u64::from(w * i as u32))) {
                Some(t) if self.is_code(img, t) && img.block_of(t).is_some_and(|s| s.addr == own) => cases.push(t),
                _ => break,
            }
        }
        (!cases.is_empty()).then_some((table, cases))
    }
}

#[cfg(test)]
mod tests {
    use crate::analysis::tests::bare;
    use crate::analysis::{Flow, Image, Section};

    #[test]
    fn pic_switch_needs_its_bound_and_one_in_edge() {
        // CMP EAX,2; JA; LEA RDX,[RIP + table]; MOVSXD RAX,[RDX + RAX*4]; ADD RAX,RDX; JMP RAX;
        // three cases; the table of offsets from itself
        let mut data = vec![0x83, 0xf8, 0x02, 0x77, 0x00, 0x48, 0x8d, 0x15, 0x0c, 0, 0, 0];
        data.extend([0x48, 0x63, 0x04, 0x82, 0x48, 0x01, 0xd0, 0xff, 0xe0, 0xc3, 0xc3, 0xc3]);
        data.extend([-3i32, -2, -1].iter().flat_map(|o| o.to_le_bytes()));
        let text = Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x1000, data };
        let img = Image {
            sections: vec![text],
            lang: &crate::lang::x86::X86_64,
            format: crate::analysis::Format::Elf,
            ..Image::default()
        };
        let hist = [0x1000, 0x1003, 0x1005, 0x100c, 0x1010];
        let (mut an, _) = bare(&hist.map(|a| (a, Flow::Fall, None)), &[]);
        (an.code_lo, an.code_hi) = (0x1000, 0x1024);
        let cases = Some(Ok((0x1018, vec![0x1015, 0x1016, 0x1017])));
        assert_eq!(an.pic_switch_table(&img, 0x1013, &hist), cases);
        // without the compare the form is there, the bound is not
        assert_eq!(an.pic_switch_table(&img, 0x1013, &hist[2..]), Some(Err(())));
        assert_eq!(an.pic_switch_table(&img, 0x1013, &hist[4..]), None);
        // a p-code branch inside an instruction after the compare splits the block
        an.insns.get_mut(&0x1005).unwrap().inner = true;
        assert_eq!(an.pic_switch_table(&img, 0x1013, &hist), Some(Err(())));
    }

    /// The tables of an x86-64 kernel, in the top 2 GiB: the disp32 of the jump and of the byte
    /// index table before it are negative.
    #[test]
    fn x86_64_kernel_switch() {
        let base = 0xffff_ffff_8100_0000u64;
        let disp = |o: u32| (base as u32 + o).to_le_bytes();
        // CMP EAX,2; JA; JMP [RAX*8 + table]; four RETs; the table, one entry past the bound
        let mut data = vec![0x83, 0xf8, 0x02, 0x77, 0x00, 0xff, 0x24, 0xc5];
        data.extend(disp(0x10));
        data.extend([0xc3; 4]);
        data.extend((0..4).flat_map(|i| (base + 0xc + i).to_le_bytes()));
        // CMP EDX,2; JA; MOVZX EAX,byte ptr [RDX + bytes]; JMP [RAX*8 + table]; the bytes
        data.extend([0x83, 0xfa, 0x02, 0x77, 0x00, 0x0f, 0xb6, 0x82]);
        data.extend(disp(0x43));
        data.extend([0xff, 0x24, 0xc5]);
        data.extend(disp(0x10));
        data.extend([0, 2, 1]);
        let text = Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: base, data };
        let img = Image { sections: vec![text], lang: &crate::lang::x86::X86_64, ..Image::default() };
        let (mut an, _) = bare(&[], &[]);
        (an.code_lo, an.code_hi) = (base, base + 0x46);
        let want = Some((base + 0x10, vec![base + 0xc, base + 0xd, base + 0xe]));
        assert_eq!(an.switch_table(&img, base + 5, &[base, base + 3]), want);
        assert_eq!(an.switch_table(&img, base + 0x3c, &[0x30, 0x33, 0x35].map(|o| base + o)), want);
    }

    /// A switch of an AArch64 kernel, whose addresses have the top bit set.
    #[test]
    fn aarch64_kernel_switch() {
        let base = 0xffff_8000_8000_0000u64;
        // cmp w0, #2; b.hi; adrp x1, table; add x1, x1, #0x30; ldrb w2, [x1, w0, uxtw];
        // adr x3, 0x20; add x2, x3, w2, sxtb #2; br x2; four rets; the bytes -1, 0, 1
        let words = [0x7100_081fu32, 0x5400_0008, 0x9000_0001, 0x9100_c021, 0x3860_4822, 0x1000_0063, 0x8b22_8862];
        let words = words.iter().chain(&[0xd61f_0040, 0xd65f_03c0, 0xd65f_03c0, 0xd65f_03c0, 0xd65f_03c0]);
        let data: Vec<u8> = words.flat_map(|w| w.to_le_bytes()).chain([0xff, 0, 1, 0]).collect();
        let text = Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: base, data };
        let img = Image { sections: vec![text], lang: &crate::lang::aarch64::AARCH64, ..Image::default() };
        let (an, _) = bare(&[], &[]);
        let hist: Vec<u64> = (0..7).map(|i| base + 4 * i).collect();
        let cases = [0x1c, 0x20, 0x24].map(|o| base + o).to_vec();
        assert_eq!(an.aarch64_switch_table(&img, base + 0x1c, &hist), Some(Ok((base + 0x30, cases, 1))));
    }
}
