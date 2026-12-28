# Microsoft RTTI: classes, their bases and their vftables

Wave 5, item 2 of [the breadth plan](../plans/breadth.md), its RTTI part. Branch `w5-rtti`, on
`0f7747edaf`; not merged. Desktop, 2026-12-28.

Java: the "Windows x86 PE RTTI Analyzer" (`RttiAnalyzer.java`, MicrosoftCodeAnalyzer), with
`ghidra/app/cmd/data/rtti` (`RttiUtil`, `Rtti1Model` .. `Rtti4Model`, `CreateRtti1BackgroundCmd` ..
`CreateRtti4BackgroundCmd`, `VfTableModel`, `CreateVfTableBackgroundCmd`), `TypeDescriptorModel`,
`CreateTypeDescriptorBackgroundCmd` and `EHDataTypeUtilities`.

Before, only the vftables and their names were made (branch `own-gap`), from a scan of the file before
the analysis. Now `analysis/rtti.rs` is the analyzer.

## How it works

1. **The vftable of `type_info`** (`type_info_vftable`; `RttiUtil.findTypeInfoVftableAddress`). Each class's
   name (`.?A...`) in the `.data` blocks has a pointer to it two words before. The value that keeps
   coming wins.
2. **The type descriptors** (RTTI 0): every aligned pointer to that vftable in `.data` that passes the
   check of a type descriptor. Each gets its data, its symbol and its plate comment.
3. **The complete object locators** (RTTI 4): each place in `.rdata`, `.data` or `.text` that holds a
   descriptor's address, 12 bytes on, if everything behind it is valid: the class hierarchy (RTTI 3), its
   array (RTTI 2) and every base class (RTTI 1).
4. **The data**: the locator, then what it leads to, class after class (`Maker::make_rtti4` .. `make_rtti0`).
   A structure that stands there already is not followed again, which ends the walk where classes lead to
   each other.
5. **The vftables**: behind each pointer to a locator. Its length is the number of words that are functions
   (`vf_table_count`, by the code found so far). Each slot gets a function.

The symbols are in the namespace of the class. A second type descriptor of the same name gets
`<name>_<address>`.

```
Analysis::run, 599 -> rtti_analyzer -> Rtti::find -> Analysis::rtti     -> factsout: data, ns, type, string
                      (vftables.rs)    (rtti.rs)     Analysis::vf_slots -> references
                                                     functions          -> create_function
```

## What is ported

| Java | here |
|---|---|
| `RttiAnalyzer.canAnalyze`, `PEUtil.isVisualStudioOrClangPe`, `PeLoader.CompilerOpinion.getOpinion` | `rtti::visual_studio_or_clang` |
| `RttiAnalyzer.added`, `locatePotentialRTTI0Entries`, `processRtti0` | `Rtti::find` |
| `RttiUtil.findTypeInfoVftableAddress`, `CommonRTTIMatchCounter`, `createTypeInfoVftableSymbol` | `type_info_vftable`, `Rtti::find` |
| `AbstractCreateDataTypeModel.doValidate` | `Program::fits` |
| `TypeDescriptorModel` (validation; `getDescriptorAsNamespace`, java:605-641) | `Program::descriptor`; `Maker::namespace` |
| `Rtti1Model` .. `Rtti4Model` | `Rtti1` .. `Rtti4` |
| `AbstractCreateDataBackgroundCmd.doApplyTo`, `CreateRtti1..4BackgroundCmd`, `CreateTypeDescriptorBackgroundCmd` | `Maker::make_rtti0` .. `make_rtti4` |
| `CreateRtti4BackgroundCmd.createAssociatedVfTables`, `VfTableModel`, `CreateVfTableBackgroundCmd` | `Maker::vftables`, `Maker::make_vftable` |
| `RttiUtil.getVfTableCount` | `Analysis::vf_table_count` |
| `RttiUtil.createSymbolFromDemangledType`, `EHDataTypeUtilities` (symbols, plate comments, functions) | `Maker::symbol`, `Maker::plate`, `Analysis::rtti_analyzer` |
| `MicrosoftDemangler.demangleType` with pointers and references to a class | `mdmang::microsoft_demangle_type` |

The models are for both pointer sizes: in a 64-bit program the fields are 4-byte offsets from the image
base. `analyze` takes 32-bit PE files only on this branch, so the 64-bit forms have only the hand-made
images of the tests.
