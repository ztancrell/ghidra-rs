# `ghidra-rs mcp`: the MCP server

A read-only MCP server (Model Context Protocol) for AI agents. It speaks JSON-RPC 2.0 on stdin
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
| `open` | `path` | loads and analyzes a binary (PE32, ELF x86-64, PSP PRX); one line: format, language, function, import and FID-name counts. Replaces the open binary. |
| `functions` | `filter` (optional) | `0xADDR name size` per function (size: bytes of its body's instructions), names matching the substring (case ignored); at most 200 lines, then a count of the rest |
| `decompile` | `addr` | the C of the function at `addr`, as the console's `print C` prints it |
| `disasm` | `addr`, `n` (1-500, default 20) | `0xADDR MNEMONIC operands` per instruction, `; name` after a call or jump to a function |
| `xrefs` | `addr` | `to` lines: instructions referring to `addr` (`call`, `jump` or `data`, and the function they are in); `from` lines: what `addr` refers to, the whole body for a function entry (jumps inside the body left out); at most 200 lines each |

Addresses are hex strings (`0x` optional) or numbers. A tool error comes back as the tool's
text with `isError: true`, one short line (`no function at 0x00401234`, `no binary open: call
open first`).

`open` runs what `rust/tools/decomp-diff.sh` runs before each function: `load file <path>`,
then the prelude of the analysis (`analyze --decomp-prelude`) through the console. `decompile`
is then `load addr <addr> <name>`, `decompile`, `print C` on that console, so its C is what
`ghidra-rs decompile -i` prints for the same function. The path may not hold whitespace (the
console reads `load file` word by word).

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
the same function after the same prelude. `tools/list` is 956 characters of tool schemas.

## Limits

- One binary open at a time; `open` takes as long as `analyze --decomp-prelude` (mercs2:
  most of a 176 s session on the MacBook Pro, 2026-12-05).
- `disasm` reads the analysis only to name call and jump targets; it decodes any address.
- The C is the console's `print C`, the first slice of the C printer (`decomp/printc.rs`).
- No edit tools: the server reads only.
