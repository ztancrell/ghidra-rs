// Reference disassembler: Ghidra's own C++ SLEIGH engine, printing in the same format as
// `ghidra-rs disasm [--pcode]`, so the two outputs can be diffed line by line.
// Build and use: see rust/README.md ("Verifying against the C++ engine").
//
// usage: sleigh_ref <x86-64.sla|x86.sla|mips32le.sla|allegrex.sla|AARCH64.sla|AARCH64_AppleSilicon.sla|ppc_*.sla|ARM8_le.sla|riscv.lp64d.sla|riscv.ilp32d.sla> <raw code file> <base address hex> [pcode|text] [<context field>=<default> ...]
#include "sleigh.hh"
#include "loadimage.hh"
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>

using namespace ghidra;

class RawImage : public LoadImage {
  uintb base;
  vector<uint1> &data;
public:
  RawImage(uintb b, vector<uint1> &d) : LoadImage("raw"), base(b), data(d) {}
  virtual void loadFill(uint1 *ptr, int4 size, const Address &addr) {
    uintb off = addr.getOffset() - base;
    for (int4 i = 0; i < size; ++i)
      ptr[i] = (off + i < data.size()) ? data[off + i] : 0;
  }
  virtual string getArchType(void) const { return "raw"; }
  virtual void adjustVma(long adjust) {}
};

struct Line : public AssemblyEmit {
  string text;
  virtual void dump(const Address &addr, const string &mnem, const string &body) { text = mnem + " " + body; }
};

struct Ops : public PcodeEmit {
  Sleigh *trans;
  string text;
  string vn(const VarnodeData &v) {
    char buf[128];
    if (v.space->getType() == IPTR_CONSTANT) {
      snprintf(buf, sizeof buf, "0x%llx:%d", (unsigned long long)v.offset, v.size);
      return buf;
    }
    string name = trans->getRegisterName(v.space, v.offset, v.size);
    if (!name.empty()) {
      const VarnodeData &r = trans->getRegister(name);
      if (r.offset == v.offset && r.size == (uint4)v.size) return name;
    }
    snprintf(buf, sizeof buf, "%s[0x%llx]:%d", v.space->getName().c_str(), (unsigned long long)v.offset, v.size);
    return buf;
  }
  virtual void dump(const Address &addr, OpCode opc, VarnodeData *outvar, VarnodeData *vars, int4 isize) {
    text += "    ";
    if (outvar != (VarnodeData *)0) text += vn(*outvar) + " = ";
    text += get_opname(opc);
    for (int4 i = 0; i < isize; ++i) {
      text += i == 0 ? " " : ", ";
      if (i == 0 && (opc == CPUI_LOAD || opc == CPUI_STORE))
        text += ((AddrSpace *)(uintp)vars[0].offset)->getName();
      else
        text += vn(vars[i]);
    }
    text += "\n";
  }
};

int main(int argc, char **argv) {
  if (argc < 4) {
    fprintf(stderr, "usage: %s <.sla> <raw code file> <base hex> [pcode|text] [<context field>=<default> ...]\n", argv[0]);
    return 2;
  }
  bool pcode = argc > 4 && strcmp(argv[4], "text") != 0;
  AttributeId::initialize();
  ElementId::initialize();
  ifstream f(argv[2], ios::binary);
  vector<uint1> data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  uintb base = strtoull(argv[3], 0, 16);
  RawImage loader(base, data);
  ContextInternal context;
  Sleigh trans(&loader, &context);
  DocumentStorage store;
  istringstream doc(string("<sleigh>") + argv[1] + "</sleigh>");
  store.registerTag(store.parseDocument(doc)->getRoot());
  trans.initialize(store);
  // the <context_set> of x86-64.pspec, of mips32.pspec or allegrex.pspec for a MIPS or Allegrex
  // .sla, or of x86.pspec for
  // any other .sla (32-bit)
  bool x64 = strstr(argv[1], "x86-64") != 0;
  // allegrex.sla (allegrex.pspec) is asked first: it has no RELP
  bool allegrex = strstr(argv[1], "allegrex.sla") != 0;
  // AARCH64.sla and AARCH64_AppleSilicon.sla (both AARCH64.pspec): its four context defaults are all 0
  bool aarch64 = strstr(argv[1], "AARCH64.sla") != 0 || strstr(argv[1], "AARCH64_AppleSilicon.sla") != 0;
  // a PowerPC .sla (ppc_*.sla): the one context default of ppc_32.pspec, linkreg, is 0, and
  // ppc_64.pspec has none
  bool ppc = strstr(argv[1], "ppc_") != 0;
  bool mips = !aarch64 && !ppc && (allegrex || strstr(argv[1], "mips") != 0);
  // ARM8_le.sla (ARMt.pspec): TMode and LRset 0
  bool arm = strstr(argv[1], "ARM8_le.sla") != 0;
  bool thumb = false;
  // riscv.lp64d.sla (RV64.pspec: MXL 2) or riscv.ilp32d.sla (RV32.pspec: MXL 1)
  bool riscv = strstr(argv[1], "riscv.") != 0;
  if (riscv) {
    context.setVariableDefault("MXL", strstr(argv[1], "lp64") != 0 ? 2 : 1);
  } else if (arm) {
    context.setVariableDefault("TMode", 0);
    context.setVariableDefault("LRset", 0);
  } else if (aarch64) {
    context.setVariableDefault("ShowPAC", 0);
    context.setVariableDefault("PAC_clobber", 0);
    context.setVariableDefault("ShowBTI", 0);
    context.setVariableDefault("ShowMemTag", 0);
  } else if (ppc) {
    context.setVariableDefault("linkreg", 0);
  } else if (mips) {
    context.setVariableDefault("PAIR_INSTRUCTION_FLAG", 0);
    if (!allegrex)
      context.setVariableDefault("RELP", 1);
  } else {
    // x86.pspec's. A .sla without these fields (Toy, Hexagon, avr8) has the defaults of the
    // command line alone.
    try {
      context.setVariableDefault("addrsize", x64 ? 2 : 1);
      context.setVariableDefault("opsize", 1);
    } catch (LowlevelError &e) {
    }
  }
  if (x64) {
    context.setVariableDefault("rexprefix", 0);
    context.setVariableDefault("longMode", 1);
  }
  // the defaults given on the command line, as `ghidra-rs disasm --context` (TMode=1: a Thumb sweep)
  // Two of them are no context fields: `badstep=<bytes>`, the bytes skipped at a word that does
  // not decode, and `truncate=<space>:<size>`, a <truncate_space> of the language's .ldefs.
  int4 step = 0;
  for (int4 i = 5; i < argc; ++i) {
    char *eq = strchr(argv[i], '=');
    if (eq == 0) continue;
    string name(argv[i], eq - argv[i]);
    if (name == "badstep") {
      step = atoi(eq + 1);
      continue;
    }
    if (name == "truncate") {
      const char *colon = strchr(eq + 1, ':');
      if (colon == 0) continue;
      istringstream ts("<truncate_space space=\"" + string(eq + 1, colon - eq - 1) + "\" size=\"" + string(colon + 1) + "\"/>");
      Document *tdoc = xml_tree(ts);
      XmlDecode decoder(&trans, tdoc->getRoot());
      TruncationTag tag;
      tag.decode(decoder);
      trans.truncateSpace(tag);
      delete tdoc;
      continue;
    }
    uintm v = strtoul(eq + 1, 0, 0);
    context.setVariableDefault(name, v);
    if (name == "TMode" && v == 1) thumb = true;
  }
  // a word that does not decode is skipped whole on MIPS32, Allegrex, AArch64 and PowerPC, as `ghidra-rs disasm` does;
  // on ARM 4 bytes, 2 in a Thumb sweep; on RISC-V 2, the alignment of its instructions
  int4 badstep = mips || aarch64 || ppc ? 4 : arm ? (thumb ? 2 : 4) : riscv ? 2 : 1;
  AddrSpace *ram = trans.getDefaultCodeSpace();
  uintb a = base, end = base + data.size();
  Line line;
  Ops ops;
  ops.trans = &trans;
  while (a < end) {
    Address addr(ram, a);
    int4 len = 0;
    try {
      len = trans.printAssembly(line, addr);
      if (a + len > end) throw BadDataError("truncated");
      printf("%016llx  %s\n", (unsigned long long)a, line.text.c_str());
      if (pcode) {
        ops.text.clear();
        try {
          trans.oneInstruction(ops, addr);
          fputs(ops.text.c_str(), stdout);
        } catch (LowlevelError &e) {
          printf("    <no p-code>\n");
        }
      }
      a += len;
    } catch (LowlevelError &e) {
      printf("%016llx  (bad)\n", (unsigned long long)a);
      a += step > 0 ? step : badstep;
    }
  }
  return 0;
}
