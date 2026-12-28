// The project store on a hand-made 32-bit .text: edits through `Project` change the analysis and
// the store together, the store's text reads back, and applying it to a fresh analysis gives the
// same program (`Project::finish`).
use ghidra_rs::analysis::{Analysis, Image, Section};
use ghidra_rs::sleigh::Sleigh;
use ghidra_rs::store::{Basis, Project, Store};
use std::collections::BTreeSet;

fn image() -> Image {
    let mut text = vec![
        0x55, 0x8b, 0xec, // 401000 PUSH EBP; MOV EBP,ESP
        0xe8, 0x08, 0x00, 0x00, 0x00, // 401003 CALL 0x401010
        0x5d, 0xc3, // 401008 POP EBP; RET
        0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // padding
        0x31, 0xc0, // 401010 XOR EAX,EAX
        0x74, 0x01, // 401012 JZ 0x401015
        0x40, // 401014 INC EAX
        0xc3, // 401015 RET
    ];
    text.resize(0x30, 0xcc);
    text.extend([0x90, 0x90, 0xc3]); // 401030 NOP; NOP; RET: reached by nothing
    text.resize(0x40, 0xcc);
    let text = Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: text };
    Image { sections: vec![text], exports: vec![(0x401000, "main".into())], ..Image::default() }
}

#[test]
fn edits_round_trip_through_the_store() {
    let path = Sleigh::sla_path("x86");
    assert!(path.exists(), "{} is missing: run rust/build-sla.sh first", path.display());
    let (sl, img) = (Sleigh::load(&path).unwrap(), image());
    let base = Analysis::run(&img, &sl, &[], false).unwrap();
    assert_eq!(base.funcs.iter().copied().collect::<Vec<_>>(), [0x401000, 0x401010]);
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());

    // a function where nothing was decoded: not before the code is there
    assert!(!p.create_function(0x401030));
    assert!(p.disassemble(0x401030) && p.create_function(0x401030));
    assert_eq!(p.body_bytes(0x401030), 3);
    // a function inside another splits it; removing it leaves the owner until a fixup
    assert_eq!(p.function_containing(0x401014), Some(0x401010));
    assert!(p.create_function(0x401014));
    assert_eq!((p.body_bytes(0x401010), p.body_bytes(0x401014)), (5, 2));
    p.remove_function(0x401014);
    assert_eq!(p.body_bytes(0x401010), 5);
    p.reflow(0x401010);
    assert_eq!((p.body_bytes(0x401010), p.function_containing(0x401014)), (6, Some(0x401010)));
    assert!(!p.store.functions.contains_key(&0x401014), "created and removed: no record left");
    // a no-return callee cuts its caller; an override of the call brings the rest back
    p.set_noreturn(0x401010, true);
    assert!(p.call_return(0x401003));
    assert_eq!(p.body_bytes(0x401000), 8);
    p.set_override(0x401003, false);
    assert_eq!(p.body_bytes(0x401000), 10);
    // a fixed body holds until the function is re-flowed
    p.set_body(0x401010, &BTreeSet::from([0x401010, 0x401012])).unwrap();
    assert_eq!(p.body_bytes(0x401010), 4);
    p.reflow(0x401010);
    assert_eq!(p.body_bytes(0x401010), 6);
    p.set_body(0x401030, &BTreeSet::from([0x401030, 0x401031])).unwrap();
    // removing a function analysis found is a record
    p.remove_function(0x401000);

    let live_bodies = p.an.bodies.clone();
    let store = p.finish(base.clone()).unwrap();
    let text = store.to_string();
    assert_eq!(
        text,
        "ghidra-rs-store 2 binary 0x0000000000000000 seeds 0x0000000000000000\n\
         code 0x00401030\n\
         reflow 0x00401010\n\
         noreturn 0x00401010 on\n\
         override 0x00401003 none\n\
         reflow 0x00401010\n\
         function 0x00401000 remove\n\
         function 0x00401030 create\n\
         body 0x00401030 0x00401030-0x00401031\n"
    );
    assert_eq!(Store::parse(&text).unwrap(), store);
    let mut again = base.clone();
    store.apply(&mut again, &img, &sl).unwrap();
    assert_eq!(again.bodies, live_bodies);
    assert_eq!(again.funcs.iter().copied().collect::<Vec<_>>(), [0x401010, 0x401030]);
}

#[test]
fn records_replay_in_edit_order() {
    let path = Sleigh::sla_path("x86");
    let (sl, img) = (Sleigh::load(&path).unwrap(), image());
    let base = Analysis::run(&img, &sl, &[], false).unwrap();
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    // code, then a clear inside what it decoded: applied clear-first, the code would come back
    assert!(p.disassemble(0x401030));
    p.clear(0x401031, 0x401031);
    assert!(p.an.insns.contains_key(&0x401032) && !p.an.insns.contains_key(&0x401031));
    // a body that would take another function's instruction is Java's overlap error
    let err = p.set_body(0x401000, &BTreeSet::from([0x401000, 0x401010])).unwrap_err();
    assert!(err.contains("overlap with range [00401010,00401011]"), "{err}");
    let store = p.finish(base).unwrap();
    assert!(store.to_string().ends_with("code 0x00401030\nclear 0x00401031-0x00401031\n"));
}

#[test]
fn removing_a_function_leaves_what_falls_into_it() {
    let path = Sleigh::sla_path("x86");
    let (sl, img) = (Sleigh::load(&path).unwrap(), image());
    // a base where 0x401014 is a function: 0x401010's body (the JZ and its target) falls into it
    let mut base = Analysis::run(&img, &sl, &[], false).unwrap();
    let made = Store::parse(&format!("{}function 0x00401014 create\n", Store::default())).unwrap();
    made.apply(&mut base, &img, &sl).unwrap();
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    assert_eq!(p.body_bytes(0x401010), 5);
    // FunctionManagerDB.removeFunction deletes the function only; fixupFunctionBody re-flows
    p.remove_function(0x401014);
    assert_eq!(p.body_bytes(0x401010), 5);
    p.reflow(0x401010);
    assert_eq!(p.body_bytes(0x401010), 6);
    // the store alone gives the same body (its `reflow` record)
    p.finish(base).unwrap();
}

#[test]
fn a_store_names_its_binary_and_seeds() {
    let basis = Basis::new(b"MZ", &[0x401010, 0x401000, 0x401010], false);
    assert_eq!(basis, Basis::new(b"MZ", &[0x401000, 0x401010], false));
    let store = Store::new(basis);
    assert!(store.check(basis).is_ok());
    assert!(store.check(Basis::new(b"MZ", &[0x401000, 0x401010], true)).unwrap_err().contains("seed set"));
    assert!(store.check(Basis::new(b"MZ!", &[0x401000, 0x401010], false)).unwrap_err().contains("binary"));
    assert_eq!(Store::parse(&store.to_string()).unwrap(), store);
}

#[test]
fn a_store_it_cannot_hold_fails() {
    const H: &str = "ghidra-rs-store 2 binary 0x0000000000000000 seeds 0x0000000000000000\n";
    let path = Sleigh::sla_path("x86");
    let (sl, img) = (Sleigh::load(&path).unwrap(), image());
    let base = Analysis::run(&img, &sl, &[], false).unwrap();
    for (text, why) in [
        ("ghidra-rs-store 1\n".to_string(), "first line"),
        (format!("{H}rename 0x00401000 main\n"), "unknown record"),
        (format!("{H}function 0x401000 create\n"), "bad address"),
        (format!("{H}function 0x00401030 create\nfunction 0x00401030 remove\n"), "second record"),
        (format!("{H}function 0x00401030 create\ncode 0x00401030\n"), "ordered record after"),
    ] {
        assert!(Store::parse(&text).unwrap_err().contains(why), "{text}");
    }
    for (text, why) in [
        (format!("{H}function 0x00401031 create\n"), "function 0x00401031: no instruction"),
        (format!("{H}code 0x00401004\n"), "code 0x00401004: no instruction"),
        (format!("{H}thunk 0x00401030 off\n"), "thunk 0x00401030: no function"),
        (
            format!("{H}code 0x00401030\nclear 0x00401030-0x00401030\noverride 0x00401030 none\n"),
            "override 0x00401030: no instruction",
        ),
    ] {
        let err = Store::parse(&text).unwrap().apply(&mut base.clone(), &img, &sl).unwrap_err();
        assert!(err.contains(why), "{err}");
    }
}

#[test]
fn the_decompilers_edits_round_trip() {
    const H: &str = "ghidra-rs-store 2 binary 0x0000000000000000 seeds 0x0000000000000000\n";
    let text = format!(
        "{H}name 0x00401000 main\nvar 0x00401000 param_1 count\n\
         comment 0x00401004 two  spaces kept\n"
    );
    let s = Store::parse(&text).unwrap();
    assert_eq!(s.to_string(), text);
    assert_eq!(s.comments[&0x401004], "two  spaces kept");
    for (text, why) in [
        (format!("{H}name 0x00401000 1main\n"), "unknown record"),
        (format!("{H}var 0x00401000 param_1 a-b\n"), "unknown record"),
        (format!("{H}comment 0x00401000\n"), "unknown record"),
        (format!("{H}name 0x00401000 a\nname 0x00401000 b\n"), "second record"),
    ] {
        assert!(Store::parse(&text).unwrap_err().contains(why), "{text}");
    }
}

/// The records of the console's `retype` read back as written: a function's locked prototype
/// and a locked stack local, one of each per function and per stack offset.
#[test]
fn retype_records_round_trip() {
    const H: &str = "ghidra-rs-store 2 binary 0x0000000000000000 seeds 0x0000000000000000\n";
    let text = format!(
        "{H}var 0x00401000 local_c count\nproto 0x00401000 __stdcall int4 main(char * argv,int4 n)\n\
         local 0x00401000 0xfffffff4 int4 * local_c\nlocal 0x00401000 0xfffffff8 char buf[4]\n\
         comment 0x00401003 the call\n"
    );
    let s = Store::parse(&text).unwrap();
    assert_eq!(s.to_string(), text);
    assert_eq!(s.protos[&0x401000], "__stdcall int4 main(char * argv,int4 n)");
    assert_eq!(s.locals[&(0x401000, 0xffff_fff4)], "int4 * local_c");
    for (text, why) in [
        (format!("{text}proto 0x00401000 void main(void)\n"), "second record"),
        (format!("{text}local 0x00401000 0xfffffff4 int4 x\n"), "second record"),
        (format!("{H}proto 0x00401000\n"), "unknown record"),
        (format!("{H}local 0x00401000 0xfffffff4\n"), "unknown record"),
    ] {
        assert!(Store::parse(&text).unwrap_err().contains(why), "{text}");
    }
}

/// One record of every kind is written and read back the same at a 32-bit address, with its 8
/// digits as ever, and at one past 32 bits, with the digits it has.
#[test]
fn every_record_round_trips_past_32_bits() {
    const H: &str = "ghidra-rs-store 2 binary 0x0000000000000000 seeds 0x0000000000000000\n";
    for base in ["0x00401", "0x200001", "0xffffffff81001"] {
        let text = format!(
            "{H}clear {base}440-{base}441\nnoreturn {base}440 on\ncode {base}440\nswitch {base}440 {base}450 {base}460\n\
             override {base}440 call_return\nreflow {base}440\nfunction {base}440 create\n\
             body {base}440 {base}440-{base}441 {base}450-{base}451\nthunk {base}440 {base}450\nthunk {base}450 off\n\
             name {base}440 main\nvar {base}440 param_1 count\nproto {base}440 int4 main(int4 count)\n\
             local {base}440 0xfffffff4 int4 x\ncomment {base}440 a note\n"
        );
        let s = Store::parse(&text).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(s.to_string(), text);
        assert_eq!(s.names.first_key_value().map(|(a, _)| format!("0x{a:08x}")), Some(format!("{base}440")));
    }
    for (record, why) in [
        // a stack offset has 32 bits: refused, not cut
        ("local 0x200001440 0x1fffffff4 int4 x", "stack offset"),
        // one spelling of an address, of hex digits only
        ("comment 0x0200001440 x", "bad address"),
        ("comment 0x+0401440 x", "bad address"),
        ("comment 0x10000000000000000 x", "bad address"),
    ] {
        assert!(Store::parse(&format!("{H}{record}\n")).unwrap_err().contains(why), "{record}");
    }
}

// Function.setNoReturn on a thunk sets the flag of the function at its end (FunctionDB.java:1160),
// and so of every thunk of it. The store gives the same flags again, also where a thunk is made or
// taken away between two marks, and where a hand-made store marks the thunk alone.
#[test]
fn a_mark_on_a_thunk_is_its_ends() {
    let mut text = vec![0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]; // 401000 CALL 0x401010; RET
    text.resize(0x10, 0xcc);
    text.extend([0xeb, 0x0e]); // 401010 JMP 0x401020
    text.resize(0x20, 0xcc);
    text.push(0xc3); // 401020 RET
    text.resize(0x30, 0xcc);
    text.push(0xc3); // 401030 RET
    let text = Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: text };
    let img = Image { sections: vec![text], ..Image::default() };
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let base = Analysis::run(&img, &sl, &[0x401000, 0x401010, 0x401020, 0x401030], true).unwrap();
    let flags = |an: &Analysis| [0x401010, 0x401020, 0x401030].map(|f| an.is_noreturn(f));
    let project = || Project::new(&img, &sl, base.clone(), Store::default());

    let mut p = project();
    p.set_noreturn(0x401010, true);
    assert_eq!(flags(&p.an), [true, true, false]);
    p.set_noreturn(0x401020, false);
    assert_eq!(flags(&p.an), [false, false, false]);
    assert!(!p.call_return(0x401000));
    p.finish(base.clone()).unwrap();

    // marked, then made a thunk of a function that returns; and no thunk any more, then marked
    let mut p = project();
    p.set_noreturn(0x401010, true);
    p.set_thunk(0x401010, Some(0x401030)).unwrap();
    assert_eq!(flags(&p.an), [false, true, false]);
    p.set_thunk(0x401010, None).unwrap();
    p.set_noreturn(0x401010, true);
    assert_eq!(flags(&p.an), [true, true, false]);
    let store = p.finish(base.clone()).unwrap();
    let mut again = base.clone();
    store.apply(&mut again, &img, &sl).unwrap();
    assert_eq!(flags(&again), [true, true, false]);

    let hand = Store::parse(&format!("{}noreturn 0x00401010 on\n", Store::default())).unwrap();
    let mut an = base.clone();
    hand.apply(&mut an, &img, &sl).unwrap();
    assert_eq!(flags(&an), [true, true, false]);
}

// Function.getThunkedFunction of a thunk that compares before its jump, as CreateFunctionCmd made it,
// until something unthunks it (FunctionDB.isThunk): clearing its jump does not.
#[test]
fn a_longer_thunk_has_a_thunked_function() {
    // 401000 CMP byte ptr [0x401040],0; JMP 0x401030
    let mut text = vec![0x80, 0x3d, 0x40, 0x10, 0x40, 0x00, 0x00, 0xeb, 0x27];
    text.resize(0x30, 0xcc);
    text.push(0xc3); // 401030 RET
    text.resize(0x48, 0);
    let text = Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: text };
    let img = Image { sections: vec![text], ..Image::default() };
    let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
    let base = Analysis::run(&img, &sl, &[0x401000, 0x401030], true).unwrap();
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    assert_eq!(p.thunked(0x401000), Some(0x401030));
    p.set_thunk(0x401000, None).unwrap();
    assert_eq!(p.thunked(0x401000), None);
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    p.clear(0x401007, 0x401008);
    assert_eq!(p.thunked(0x401000), Some(0x401030));
    p.set_noreturn(0x401030, true);
    assert!(p.an.is_noreturn(0x401000));
    p.finish(base).unwrap();
}

/// Functions around E, 0x401020: G jumps there, N after a NOP, H from behind it; the calls of G, E and
/// N each have a RET behind them.
fn thunks() -> Image {
    let mut text = vec![0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3, 0xcc, 0xcc]; // 401000 C: CALL G; RET
    text.extend([0xe8, 0x13, 0x00, 0x00, 0x00, 0xc3, 0xcc, 0xcc]); // 401008 D: CALL E; RET
    text.extend([0xeb, 0x0e, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc]); // 401010 G: JMP E
    text.extend([0x90, 0xeb, 0x05, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc]); // 401018 N: NOP; JMP E
    text.push(0xc3); // 401020 E: RET
    text.resize(0x30, 0xcc);
    text.push(0xc3); // 401030 P: RET
    text.resize(0x40, 0xcc);
    text.extend([0xeb, 0xde, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc]); // 401040 H: JMP E
    text.extend([0xe8, 0xcb, 0xff, 0xff, 0xff, 0xc3]); // 401048 M: CALL N; RET
    let text = Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: text };
    Image { sections: vec![text], ..Image::default() }
}

const C: u64 = 0x401000;
const D: u64 = 0x401008;
const G: u64 = 0x401010;
const N: u64 = 0x401018;
const E: u64 = 0x401020;
const P: u64 = 0x401030;
const HI: u64 = 0x401040;
const M: u64 = 0x401048;

/// The analysis of `thunks` with these functions marked and the code behind the calls of `cut` not
/// decoded.
fn marked(img: &Image, sl: &Sleigh, marks: &[u64], cut: &[u64]) -> Analysis {
    let mut an = Analysis::run(img, sl, &[C, D, G, N, E, P, HI, M], true).unwrap();
    assert_eq!(an.thunk_of, [(G, E), (N, E), (HI, E)].into());
    assert!(!an.is_noreturn(E));
    an.noreturn.extend(marks);
    for &f in cut {
        an.insns.remove(&(f + 5));
    }
    for f in [C, D, M] {
        let body = an.body_of(f);
        an.bodies.insert(f, body);
    }
    an
}

fn replay(text: &str, base: &Analysis, img: &Image, sl: &Sleigh) -> Result<Analysis, String> {
    let mut an = base.clone();
    Store::parse(&format!("{}{text}", Store::default())).unwrap().apply(&mut an, img, sl)?;
    Ok(an)
}

// The flag of E goes with those of its thunks, and the bodies of what calls any of them: C's grows by
// the RET that is in the listing already, live and on replay.
#[test]
fn a_cleared_mark_regrows_the_callers_of_the_thunks() {
    let (img, sl) = (thunks(), Sleigh::load(&Sleigh::sla_path("x86")).unwrap());
    let base = marked(&img, &sl, &[E, G, N, HI], &[]);
    assert_eq!([C, D, M].map(|f| base.bodies[&f].len()), [1, 1, 1]);
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    p.set_noreturn(E, false);
    assert_eq!([C, D, M].map(|f| p.an.bodies[&f].len()), [2, 2, 2]);
    p.finish(base).unwrap();
}

// ClearFalseNoReturn looks at a function once, with its thunks: the calls of all of them get what is
// behind them decoded, whichever of the functions comes first, and though N is no one-jump body.
#[test]
fn clear_false_noreturn_takes_the_calls_of_the_thunks() {
    let (img, sl) = (thunks(), Sleigh::load(&Sleigh::sla_path("x86")).unwrap());
    let base = marked(&img, &sl, &[E, G, N, HI], &[C, D, M]);
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    let mut out = Vec::new();
    ghidra_rs::edits::clear_false_noreturn(&mut p, &mut out).unwrap();
    assert_eq!([C, D, M].map(|f| p.an.bodies[&f].len()), [2, 2, 2]);
    assert!([E, G, N, HI].iter().all(|f| !p.an.is_noreturn(*f)));
    let out = String::from_utf8(out).unwrap();
    assert_eq!(out.matches(",cleared,").count(), 1, "{out}");
    p.finish(base).unwrap();
}

// The flag is one, whichever function a record names, and the last record holds.
#[test]
fn a_store_gives_a_mark_to_every_thunk() {
    let (img, sl) = (thunks(), Sleigh::load(&Sleigh::sla_path("x86")).unwrap());
    let flags = |an: &Analysis| [G, N, E, HI].map(|f| (an.is_noreturn(f), an.noreturn.contains(&f)));
    // E marked by its name alone, and one more thunk of it
    let base = marked(&img, &sl, &[E], &[]);
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    p.set_thunk(P, Some(E)).unwrap();
    assert!(p.an.is_noreturn(P));
    p.finish(base).unwrap();

    let base = marked(&img, &sl, &[], &[]);
    let an = replay("noreturn 0x00401020 on\n", &base, &img, &sl).unwrap();
    assert_eq!(flags(&an), [(true, true); 4]);
    assert_eq!([C, D, M].map(|f| an.bodies[&f].len()), [1, 1, 1]);
    let an = replay("noreturn 0x00401020 off\nnoreturn 0x00401010 on\n", &base, &img, &sl).unwrap();
    assert_eq!(flags(&an), [(true, true); 4]);
    let an = replay("noreturn 0x00401010 on\nnoreturn 0x00401020 off\n", &base, &img, &sl).unwrap();
    assert_eq!(flags(&an), [(false, false); 4]);
}

// FunctionManagerDB.setThunkedFunction throws where the thunked function is none of the program, and
// for a loop.
#[test]
fn a_thunk_record_needs_its_function() {
    let (img, sl) = (thunks(), Sleigh::load(&Sleigh::sla_path("x86")).unwrap());
    let base = marked(&img, &sl, &[], &[]);
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    p.set_thunk(P, Some(E)).unwrap();
    p.remove_function(E);
    assert_eq!(p.thunked(P), None);
    let store = p.finish(base.clone()).unwrap();
    assert!(!store.to_string().contains("0x00401030 0x00401020"), "{store}");

    let err = |text: &str| replay(text, &base, &img, &sl).err();
    let why = err("thunk 0x00401030 0x00401031\n").expect("no function there");
    assert!(why.contains("0x00401031"), "{why}");
    let why = err("thunk 0x00401020 0x00401030\nthunk 0x00401030 0x00401020\n").expect("a loop");
    assert!(why.contains("loop"), "{why}");
}

// The thunk records hold together: E a thunk of H, which was one of E, whatever address comes first.
#[test]
fn a_store_turns_a_thunk_around() {
    let (img, sl) = (thunks(), Sleigh::load(&Sleigh::sla_path("x86")).unwrap());
    let base = marked(&img, &sl, &[], &[]);
    let an = replay("thunk 0x00401020 0x00401040\nthunk 0x00401040 off\n", &base, &img, &sl).unwrap();
    assert_eq!(an.thunk_of, [(G, E), (N, E), (E, HI)].into());
}

// A function removed and made again has the same thunk live and on replay, so a mark reaches the same
// functions.
#[test]
fn a_function_made_again_keeps_its_thunk_on_replay() {
    let (img, sl) = (thunks(), Sleigh::load(&Sleigh::sla_path("x86")).unwrap());
    let base = marked(&img, &sl, &[], &[]);
    for f in [G, N, E, P] {
        let mut p = Project::new(&img, &sl, base.clone(), Store::default());
        p.remove_function(f);
        assert!(p.create_function(f));
        p.set_noreturn(f, true);
        if let Err(why) = p.finish(base.clone()) {
            panic!("0x{f:08x}: {why}");
        }
    }
}

// Function.setThunkedFunction refuses a loop also where the function is a thunk already: G of N, then N
// of G; the thunk it was stays.
#[test]
fn a_thunk_made_another_ones_makes_no_loop() {
    let (img, sl) = (thunks(), Sleigh::load(&Sleigh::sla_path("x86")).unwrap());
    let base = marked(&img, &sl, &[], &[]);
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    p.set_thunk(G, Some(N)).unwrap();
    assert!(p.set_thunk(N, Some(G)).is_err_and(|e| e.contains("loop")));
    assert!(p.set_thunk(N, Some(N)).is_err());
    assert_eq!(p.an.thunk_of, [(G, N), (N, E), (HI, E)].into());
    p.finish(base).unwrap();
}

// FunctionManagerDB.doRemoveFunction: the first thunk goes with the function, the others are plain, and
// stay so when it is made again.
#[test]
fn a_function_takes_its_first_thunk_with_it() {
    let (img, sl) = (thunks(), Sleigh::load(&Sleigh::sla_path("x86")).unwrap());
    let base = marked(&img, &sl, &[], &[]);
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    p.remove_function(E);
    assert!([E, G].iter().all(|f| !p.an.funcs.contains(f)));
    assert!([N, HI].iter().all(|f| p.an.funcs.contains(f) && p.thunked(*f).is_none()));
    assert!(p.create_function(E));
    assert_eq!([N, HI].map(|f| p.thunked(f)), [None; 2]);
    let store = p.finish(base.clone()).unwrap().to_string();
    assert!(store.contains("function 0x00401010 remove"), "{store}");
    // a store of before says of the function alone that it is gone
    let an = replay("function 0x00401020 remove\nthunk 0x00401010 off\n", &base, &img, &sl).unwrap();
    assert!(an.funcs.contains(&G) && !an.funcs.contains(&E));
}

// CreateFunctionCmd.resolveThunk: a thunk of more than one instruction (N: NOP; JMP E) is one again, and
// one a store makes is one at once.
#[test]
fn a_longer_thunk_made_again_is_a_thunk() {
    let (img, sl) = (thunks(), Sleigh::load(&Sleigh::sla_path("x86")).unwrap());
    let base = marked(&img, &sl, &[], &[]);
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    p.remove_function(N);
    assert!(p.create_function(N));
    assert_eq!(p.thunked(N), Some(E));
    let store = p.finish(base.clone()).unwrap();
    assert_eq!(
        replay(store.to_string().split_once('\n').unwrap().1, &base, &img, &sl).unwrap().thunk_of,
        base.thunk_of
    );
    let base = Analysis::run(&img, &sl, &[E, M], true).unwrap();
    assert!(!base.funcs.contains(&N) && base.insns.contains_key(&N));
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    assert!(p.create_function(N));
    assert_eq!(p.thunked(N), Some(E));
    p.finish(base).unwrap();
}

// A body analysis cut and the flow from the entry differ: a function made again has the flow's, live and
// on replay (`reflow`).
#[test]
fn a_function_made_again_has_the_same_body_on_replay() {
    let (img, sl) = (thunks(), Sleigh::load(&Sleigh::sla_path("x86")).unwrap());
    let mut base = marked(&img, &sl, &[], &[]);
    base.bodies.insert(C, vec![C]); // less its RET
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    p.remove_function(C);
    assert!(p.create_function(C));
    assert_eq!(p.an.bodies[&C].len(), 2);
    p.finish(base).unwrap();
}

// 401000 CALL 401020; JNZ 401040; JNZ 401050; RET | 401010 INT3; RET (`__break`, a function of the analysis) |
// 401020 JMP 401030 | 401030 RET | 401040 INT3; RET (`__break`, no function) | 401050 `__security_check_cookie`
fn patterns() -> Image {
    let mut d: Vec<u8> = vec![0xe8, 0x1b, 0, 0, 0, 0x75, 0x39, 0x75, 0x47, 0xc3];
    let cookie = vec![0x3b, 0x0d, 0, 0x10, 0x40, 0, 0x75, 1, 0xc3, 0xe9, 0x01, 0, 0, 0, 0xcc, 0xc3];
    for (at, c) in [(0x10, vec![0xcc, 0xc3]), (0x20, vec![0xeb, 0x0e]), (0x30, vec![0xc3]), (0x40, vec![0xcc, 0xc3])] {
        d.resize(at, 0);
        d.extend(c);
    }
    d.resize(0x50, 0);
    d.extend(cookie);
    let s = Section { name: ".text".into(), exec: true, readonly: true, zero_tail: 0, addr: 0x401000, data: d };
    Image { sections: vec![s], ..Image::default() }
}

// The marks and labels of start patterns, live against replay: every one of these sessions is saved.
#[test]
fn pattern_marks_and_labels_replay() {
    let (img, sl) = (patterns(), Sleigh::load(&Sleigh::sla_path("x86")).unwrap());
    let base = Analysis::run(&img, &sl, &[0x401000, 0x401010, 0x401020, 0x401030], true).unwrap();
    let (brk, t, e, made, cookie) = (0x401010, 0x401020, 0x401030, 0x401040, 0x401050);
    let saved = |edits: &dyn Fn(&mut Project)| {
        let mut p = Project::new(&img, &sl, base.clone(), Store::default());
        edits(&mut p);
        p.finish(base.clone()).map(|s| s.to_string())
    };
    // off, then on: the mark of the pattern is gone in both
    saved(&|p| {
        p.set_noreturn(brk, false);
        p.set_noreturn(brk, true);
    })
    .unwrap();
    // a function made at a pattern and removed has neither its label nor its mark, and leaves no record
    for f in [made, cookie] {
        let store = saved(&|p| {
            assert!(p.create_function(f));
            p.remove_function(f);
            p.reflow(0x401000);
        })
        .unwrap();
        assert!(!store.contains("function"), "{store}");
    }
    // the same over two sessions
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    assert!(p.create_function(cookie));
    let store = p.finish(base.clone()).unwrap();
    let mut an = base.clone();
    store.apply(&mut an, &img, &sl).unwrap();
    let mut p = Project::new(&img, &sl, an, store);
    p.remove_function(cookie);
    p.reflow(0x401000);
    p.finish(base.clone()).unwrap();
    // an `off` before the function is removed and made again still holds
    saved(&|p| {
        assert!(p.create_function(made));
        p.set_noreturn(made, false);
        p.remove_function(made);
        assert!(p.create_function(made));
    })
    .unwrap();
    // `__break` a thunk of E, then a mark on another thunk of E
    saved(&|p| {
        p.set_thunk(brk, Some(e)).unwrap();
        p.set_noreturn(t, true);
    })
    .unwrap();
    // an `end` record names its end: the thunk made another one's later has that one's flag
    let store = saved(&|p| {
        assert!(p.create_function(made));
        p.set_noreturn(brk, false);
        p.set_noreturn(t, false);
        p.set_thunk(t, Some(made)).unwrap();
        p.set_thunk(t, Some(brk)).unwrap();
    })
    .unwrap();
    assert!(store.contains("noreturn 0x00401020 end 0x00401040\n"), "{store}");
}

// A function made again keeps the body it gets then: removing the function its flow runs into changes
// nothing (FunctionManagerDB.doRemoveFunction), live and on replay.
#[test]
fn a_function_made_again_keeps_its_body_when_another_goes() {
    let (img, sl) = (thunks(), Sleigh::load(&Sleigh::sla_path("x86")).unwrap());
    let base = marked(&img, &sl, &[], &[]);
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    p.remove_function(N);
    assert!(p.create_function(N));
    let body = p.an.bodies[&N].clone();
    p.remove_function(E);
    assert_eq!(p.an.bodies[&N], body);
    p.finish(base).unwrap();
}

// A stub a `thunk="true"` pattern matches (MIPS: lui t7; lw t9,(t7); jr t9; addiu t8,t7): made by an edit it
// is a thunk, its target a function the project knows the body of; taken off by an edit it stays off.
#[test]
fn a_pattern_thunk_an_edit_takes_off_stays_off_mips() {
    let lang = ghidra_rs::lang::by_id("MIPS:LE:32:default").unwrap();
    let sl = lang.load_sleigh(&lang.sla_path()).unwrap();
    // 401000 jal 401040; nop; jal 401020; nop; jr ra; nop | 401020 jr ra; nop | 401040 the stub
    let mut w = vec![0u32; 0x40];
    (w[0], w[2], w[4], w[8]) = (0x0c000000 | (0x401040 >> 2), 0x0c000000 | (0x401020 >> 2), 0x03e00008, 0x03e00008);
    (w[16], w[17], w[18], w[19]) = (0x3c0f0040, 0x8df92000, 0x03200008, 0x25f82000);
    let mk = |n: &str, exec, addr, data| Section { name: n.into(), exec, readonly: true, zero_tail: 0, addr, data };
    let text = w.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>();
    let mut data = 0x401020u32.to_le_bytes().to_vec();
    data.resize(0x20, 0);
    let img = Image {
        lang,
        sections: vec![mk(".text", true, 0x401000, text), mk(".rodata", false, 0x402000, data)],
        ..Image::default()
    };
    let base = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
    for off in [false, true] {
        let mut p = Project::new(&img, &sl, base.clone(), Store::default());
        assert!(p.create_function(0x401040));
        assert_eq!(p.an.thunk_of.get(&0x401040), Some(&0x401020));
        assert!(p.owners_at(0x401020).contains(&0x401020));
        if off {
            p.set_thunk(0x401040, None).unwrap();
        }
        p.finish(base.clone()).unwrap();
    }
}

// FunctionManagerDB.removeFunction leaves the bodies that flow into the function as they are: a mark or a
// function made before the removal gave them their body, and a replay has the same.
#[test]
fn what_flows_into_a_removed_function_keeps_its_body() {
    let (img, sl) = (thunks(), Sleigh::load(&Sleigh::sla_path("x86")).unwrap());
    let base = marked(&img, &sl, &[], &[]);
    // a mark on a thunk, then its end goes: N (NOP; JMP E) does not run on into E's code
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    p.set_noreturn(G, true);
    p.remove_function(E);
    assert_eq!(p.an.bodies[&N].len(), 2);
    let store = p.finish(base.clone()).unwrap().to_string();
    assert!(store.contains("body 0x00401018 "), "{store}");
    // E a thunk of P, a mark, then P goes, and E with it as its first thunk
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    p.set_thunk(E, Some(P)).unwrap();
    p.set_noreturn(G, true);
    p.remove_function(P);
    assert!(!p.an.funcs.contains(&E));
    p.finish(base).unwrap();
}

// CreateFunctionCmd.subtractBodyFromExisting (java:407-460): a function made inside a body that a record
// fixed takes its range out of that body, live and on replay. No instruction is in two bodies.
#[test]
fn a_function_made_inside_a_fixed_body_cuts_it() {
    let (img, sl) = (thunks(), Sleigh::load(&Sleigh::sla_path("x86")).unwrap());
    let base = marked(&img, &sl, &[], &[]);
    let jump = N + 1;
    // removing E fixes the body of N, which flows into it
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    p.remove_function(E);
    assert_eq!(p.an.bodies[&N], [N, jump]);
    assert!(p.create_function(jump));
    assert_eq!((&p.an.bodies[&N][..], &p.an.bodies[&jump][..]), (&[N][..], &[jump, E][..]));
    let store = p.finish(base.clone()).unwrap().to_string();
    assert!(store.contains("body 0x00401018 0x00401018-0x00401018\n"), "{store}");
    // N made again has a fixed body too
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    p.remove_function(N);
    assert!(p.create_function(N));
    assert!(p.create_function(jump));
    assert_eq!((&p.an.bodies[&N][..], &p.an.bodies[&jump][..]), (&[N][..], &[jump][..]));
    p.finish(base).unwrap();
}

/// The MIPS image of the stub at 0x401040, which jumps through 0x402000 to 0x401020, with `edit` on its words.
fn mips_stub(edit: impl Fn(&mut Vec<u32>)) -> (Image, Sleigh) {
    let lang = ghidra_rs::lang::by_id("MIPS:LE:32:default").unwrap();
    let sl = lang.load_sleigh(&lang.sla_path()).unwrap();
    // 401000 jal 401040; nop; jal 401020; nop; jr ra; nop | 401020 jr ra; nop | 401040 the stub
    let mut w = vec![0u32; 0x40];
    (w[0], w[2], w[4], w[8]) = (0x0c000000 | (0x401040 >> 2), 0x0c000000 | (0x401020 >> 2), 0x03e00008, 0x03e00008);
    (w[16], w[17], w[18], w[19]) = (0x3c0f0040, 0x8df92000, 0x03200008, 0x25f82000);
    edit(&mut w);
    let mk = |n: &str, exec, addr, data| Section { name: n.into(), exec, readonly: true, zero_tail: 0, addr, data };
    let text = w.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>();
    let mut data = 0x401020u32.to_le_bytes().to_vec();
    data.resize(0x20, 0);
    let sections = vec![mk(".text", true, 0x401000, text), mk(".rodata", false, 0x402000, data)];
    (Image { lang, sections, ..Image::default() }, sl)
}

// FunctionStartAnalyzer's thunk command runs once, when the function at the match is added (java:331-335):
// a stub made while its target lies in another function's body is no thunk, and stays none when the target
// is made a function later, live and on replay.
#[test]
fn a_pattern_thunk_is_what_it_was_when_its_function_was_made_mips() {
    // 401008 beq a0,zero,401020: the target is in the body of 0x401000
    let (img, sl) = mips_stub(|w| w[2] = 0x10800005);
    let base = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    assert!(p.create_function(0x401040));
    assert!(p.create_function(0x401020));
    assert!(p.an.thunk_of.is_empty(), "{:x?}", p.an.thunk_of);
    let store = p.finish(base.clone()).unwrap().to_string();
    assert!(store.contains("thunk 0x00401040 off\n"), "{store}");
    // the target first: a thunk
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    assert!(p.create_function(0x401020));
    assert!(p.create_function(0x401040));
    assert_eq!(p.an.thunk_of, [(0x401040, 0x401020)].into());
    p.finish(base).unwrap();
}

// The function a pattern's thunk makes at its target is a thunk itself where its code says so
// (CreateFunctionCmd.resolveThunk), live and on replay.
#[test]
fn the_target_of_a_pattern_thunk_is_a_thunk_by_its_code_mips() {
    // 401020 j 401030; nop | 401030 jr ra; nop
    let (img, sl) = mips_stub(|w| (w[8], w[12]) = (0x08000000 | (0x401030 >> 2), 0x03e00008));
    let base = Analysis::run(&img, &sl, &[0x401000, 0x401030], true).unwrap();
    let mut p = Project::new(&img, &sl, base.clone(), Store::default());
    assert!(p.create_function(0x401040));
    assert_eq!(p.an.thunk_of, [(0x401020, 0x401030), (0x401040, 0x401020)].into());
    p.finish(base).unwrap();
}
