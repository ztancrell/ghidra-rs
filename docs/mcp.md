# `ghidra-rs mcp`: the MCP server

An MCP server (Model Context Protocol) for AI agents, with eight tools: five that read and
three that edit (`rename`, `retype`, `comment`). Superseded: "A read-only MCP server" (until
2026-12-06). It speaks JSON-RPC 2.0 on stdin
and stdout, one message per line, and answers `initialize`, `ping`, `tools/list` and
`tools/call`. Messages without an `id` (notifications) get no reply. Code:
`rust/ghidra-rs/src/mcp.rs` (the server), `rust/ghidra-rs/src/json.rs` (its JSON).

## Client config

```json
{
  "mcpServers": {
    "ghidra-rs": {
      "command": "/path/to/ghidra-rs/rust/target/release/ghidra-rs",
      "args": ["mcp"],
      "env": {
        "GHIDRA_RS_SLA": "/path/to/ghidra-rs/Ghidra/Processors/x86/data/languages/x86.sla",
        "GHIDRA_RS_FID": "/path/to/ghidra/Ghidra/Features/FunctionID/data"
      }
    }
  }
}
```

For Claude Code: `claude mcp add ghidra-rs -e GHIDRA_RS_SLA=... -- /path/to/ghidra-rs mcp`.
`GHIDRA_RS_SLA` and `GHIDRA_RS_FID` are read as `ghidra-rs analyze` reads them (see
`rust/README.md`, "The .sla file" and "Function ID"); without FID databases functions keep
their `func_0x...` names.

## Tools

| tool | arguments | returns |
|---|---|---|
| `open` | `path`, `store` (optional) | loads and analyzes a binary (PE32, ELF x86-64, PSP PRX); one line: format, language, function, import and FID-name counts, and where edits are kept. Replaces the open binary. `store` is the project store file of the edits: read if it is there, made if not. |
| `functions` | `filter` (optional) | `0xADDR name size` per function (size: bytes of its body's instructions), those whose name contains `filter` or whose address, as printed, starts with it (`0x...`), case ignored; at most 200 lines, then a count of the rest |
| `decompile` | `addr` | the C of the function at `addr`, as the console's `print C` prints it |
| `disasm` | `addr`, `n` (1-500, default 20) | `0xADDR MNEMONIC operands` per instruction, `; name` after a call or jump to a function |
| `xrefs` | `addr` | `to` lines: instructions referring to `addr` (`call`, `jump` or `data`, and the function they are in); `from` lines: what `addr` refers to, the whole body for a function entry (jumps inside the body left out); at most 200 lines each |
| `rename` | `addr`, `name`, `var` (optional) | renames the function at `addr` to `name`, or with `var` that variable of it; the function's new C |
| `retype` | `addr`, `var`, `type` | the parameter or stack local `var` of the function at `addr` takes the C type (`char *`, `int4`); the function's new C |
| `comment` | `addr`, `text` | sets the pre comment at the instruction `addr`; the new C of the function holding it |

Addresses are hex strings (`0x` optional) or numbers. A tool error comes back as the tool's
text with `isError: true`, one short line (`no function at 0x00401234`, `no binary open: call
open first`).

`open` runs what `rust/tools/decomp-diff.sh` runs before each function: `load file <path>`,
then the prelude of the analysis (`analyze --decomp-prelude`) through the console. `decompile`
is then `load addr <addr> <name>`, `decompile`, `print C` on that console, so its C is what
`ghidra-rs decompile -i` prints for the same function. The path may not hold whitespace (the
console reads `load file` word by word).

## Edits

`rename`, `retype` and `comment` run the console's command of that name (`rust/README.md`,
"Project store and the editing scripts" and "Retyping a parameter or a local") on the function
at `addr`: `rename` and `retype` of a variable decompile it first, since the console finds
variables in the decompiled function. Each then decompiles the function again and returns its
C, so the reply shows the edit (a retype needs the fresh decompile).

- With `store` on `open`, every edit is written to that file at once. A later session that
  opens the same store, or `ghidra-rs decompile -i <script> --store <file>`, shows the edits.
  A store made on another binary is refused.
- Without `store`, the edits are kept in memory: they show for the rest of the session and
  are gone in the next.
- `name` and `var` are one word; `name` is a C identifier. `type` and `text` keep their words
  with single spaces between them.
- A failed edit is a tool error with the console's message, and nothing is recorded:
  `retype: the function has no variable nosuch`, `Error parsing C declaration: unknown type
  bogus_t`, `rename: nosuch is neither the function nor one of its variables`.
- An edit whose function then fails to decompile (a retype the decompiler has not ported, say)
  is undone: the store, its file and the function's name are as before the call, and the tool
  error is the decompile's message.

On mercs2 with a new store, function 0x58d030 (2026-12-06, MacBook Pro), each reply's text:

```
open      PE32, Intel/AMD 32-bit x86, 29800 functions, 1022 imports, 1556 FID names; edits kept in .../mercs2.store (new)
decompile xunknown4 func_0x0058d030(uint4 param_1)
          {
            if ((((param_1 & 1) == 0) || ((param_1 & 6) != 2)) || ((param_1 & 0x1f8) != 0x20)) {
            ...
rename    {"addr":"0x58d030","name":"mcp_fn"}
          xunknown4 mcp_fn(uint4 param_1)
retype    {"addr":"0x58d030","var":"param_1","type":"char *"}
          xunknown4 mcp_fn(char *param_1)
rename    {"addr":"0x58d030","var":"param_1","name":"text"}
          xunknown4 mcp_fn(char *text)
comment   {"addr":"0x58d030","text":"checked by mcp"}
          xunknown4 mcp_fn(char *text)
          {
                              /* checked by mcp */
            if (((((uint4)text & 1) == 0) || (((uint4)text & 6) != 2)) || (((uint4)text & 0x1f8) != 0x20)) {
            ...
```

The store then holds four records (`name`, `var`, `proto`, `comment`), and a new session that
opens it prints the same C for `decompile`. The same edits without `store` print the same C in
their session; a new session prints `func_0x0058d030(uint4 param_1)` again.

## A session

On mercs2 (`Mercenaries2.analysis.exe`, M8 function 0x401000), each reply's text:

```
open      PE32, Intel/AMD 32-bit x86, 29770 functions, 1022 imports, 1555 FID names
functions {"filter":"security"}
          0x009eec5e @__security_check_cookie@4 15
          0x009eefc4 ___security_init_cookie 148
          ...
decompile xunknown4 func_0x00401000(void)
          {
            int4 in_EAX;
            iRam0256f88a = iRam0256f88a + -1;
            ...
disasm    0x00401000 JMP 0x513c20  ; func_0x00513c20
          ...
xrefs     to 0x00401000: 2
            0x0040119a call in func_0x00401080
            0x0040145d call in func_0x00401200
          from 0x00401000: 1
            0x00401000 -> 0x00513c20 jump func_0x00513c20
```

The `decompile` text is byte-identical to the `print C` output of `ghidra-rs decompile -i` on
the same function after the same prelude. `tools/list` is 1,809 characters of tool schemas
(superseded: 956, with the five reading tools). This session is of 2026-12-05; the counts
`open` prints have moved since (29,800 functions and 1,556 FID names on 2026-12-06).

## Limits

- One binary open at a time; `open` takes as long as `analyze --decomp-prelude` (mercs2:
  most of a 176 s session on the MacBook Pro, 2026-12-05).
- `disasm` reads the analysis only to name call and jump targets; it decodes any address.
- The C is the console's `print C`, the first slice of the C printer (`decomp/printc.rs`).
- `retype` covers what the console's does: a parameter or a stack local; a local in a register
  or a temporary is a tool error.
- From a store, the console takes the names, variable names, prototypes, locals and comments.
  The analysis `open` runs does not read the store's function and body records (those of
  `ghidra-rs edit`).
- An edit whose function then fails to decompile is undone (in memory and in the store file)
  and comes back as that decompile's error. Superseded: "the record stays in the store" (until
  2026-12-06); the undo is `Program::edit` in `rust/ghidra-rs/src/mcp.rs`.
- Superseded: "No edit tools: the server reads only" (until 2026-12-06).
