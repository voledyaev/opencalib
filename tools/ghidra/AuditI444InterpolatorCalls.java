// Enumerate aligned CALLS encodings, decode each descriptor setup and compare the CSV.
// @category opencalib
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.lang.Register;
import ghidra.program.model.scalar.Scalar;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

public class AuditI444InterpolatorCalls extends GhidraScript {
    private static final int BASE = 0xc00000;
    private static final Map<Integer, Integer> TARGETS = Map.of(
        0xc16142, 70, 0xc16552, 69, 0xc35794, 62, 0xc165c4, 33, 0xc1fa64, 17, 0xc1642c, 31);
    private PseudoDisassembler decoder;
    private byte[] rom;
    private int checkedBetween;

    private static void need(boolean ok, String what) {
        if (!ok) throw new IllegalStateException(what);
    }

    private int word(int pc) {
        return (rom[pc-BASE] & 255) | ((rom[pc-BASE+1] & 255) << 8);
    }

    private PseudoInstruction at(int pc) throws Exception {
        var ins = decoder.disassemble(toAddr(pc));
        need(ins != null, String.format("decode %06X", pc));
        return ins;
    }

    private void exact(int pc, String mnemonic) throws Exception {
        need(at(pc).toString().equals(mnemonic), String.format("%06X expected %s", pc, mnemonic));
    }

    private int immediate(int pc) throws Exception {
        var ins = at(pc);
        int value = word(pc+2);
        Object[] arguments = ins.getOpObjects(1);
        need(word(pc) == 0xfce6 && ins.getLength() == 4 && ins.getMnemonicString().equals("mov")
             && ins.getRegister(0).getName().equals("r12") && arguments.length == 1
             && arguments[0] instanceof Scalar && ((Scalar)arguments[0]).getUnsignedValue() == value,
             String.format("R12 load %06X", pc));
        return value;
    }

    private void preservesR12(PseudoInstruction ins) {
        String mnemonic = ins.getMnemonicString();
        // Only straight-line transfer instructions observed between the 280 short setups.
        need(Set.of("mov", "movb", "movbz", "movbs", "extp").contains(mnemonic)
             && ins.getFlowType().isFallthrough(), "unexpected side effect: " + ins);
        for (Object out : ins.getResultObjects()) {
            if (out instanceof Register) {
                need(!((Register)out).getBaseRegister().getName().equals("r12"), "R12 write: " + ins);
            }
        }
        if (!mnemonic.equals("extp")) {
            String dest = ins.getDefaultOperandRepresentation(0);
            need(Set.of("r13", "r14", "r7", "r6", "RL6", "RL2", "RL1", "RL7", "0x157a")
                 .contains(dest), "unreviewed write: " + ins);
        }
        checkedBetween++;
    }

    private void checkDirectEntries(Set<Integer> protectedWords) throws Exception {
        // Known code region. Include even untrusted aligned candidates, then reject operand hits.
        var apparent = new TreeSet<Integer>();
        for (int i=0; i<0x80000-3; i+=2) {
            int pc = BASE+i, op = rom[i]&255, target;
            if ((op&15) == 13 || op == 0xbb) {
                target = pc + 2 + 2*rom[i+1];
            } else if (Set.of(0x8a, 0x9a, 0xaa, 0xba).contains(op) && (rom[i+3]&15) == 0) {
                target = pc + 4 + 2*rom[i+2];
            } else if (op == 0xca || op == 0xea) {
                target = (pc&0xff0000) | word(pc+2);
            } else if (op == 0xda || op == 0xfa) {
                target = ((rom[i+1]&255)<<16) | word(pc+2);
            } else {
                continue;
            }
            if (protectedWords.contains(target)) apparent.add(pc);
        }
        var operands = Map.of(0xc1d290,"jb 0xfd2e.0x7,0xc1d2ac", 0xc1d48a,"mov 0xc0ea,0xff1c",
                              0xc1d5f4,"movb RL2,0x19dd", 0xc35574,"movbz r12,0x423d",
                              0xc40402,"mov [r0+#0xaa],r7");
        need(apparent.equals(operands.keySet()), "unexpected direct entry: " + apparent);
        for (var e : operands.entrySet()) {
            exact(e.getKey()-2, e.getValue());
            need(at(e.getKey()-2).getLength() == 4, "not an operand");
        }
    }

    private void checkEarlier(int descriptor, int load, int call) throws Exception {
        int pc = load-2;
        while (pc >= call-100 && !(word(pc) == 0xfce6 && word(pc+2) == descriptor)) pc -= 2;
        need(pc >= call-100 && immediate(pc) == descriptor, "earlier CSV candidate");
        boolean previousCall = false;
        for (pc += 4; pc<load;) {
            var ins = at(pc);
            if (ins.getMnemonicString().equals("calls")) previousCall = true;
            if (call == 0xc3bc56 && ins.getMnemonicString().equals("jmpr")) {
                need(ins.toString().startsWith("jmpr cc_UC,") && ins.getFlows()[0].getOffset() > call,
                     "earlier path must skip this call");
                return;
            }
            pc += ins.getLength();
        }
        need(pc == load && previousCall, "earlier pointer had no intervening call");
    }

    private void descriptor(int addr, int count, int axis, int cells) {
        need((rom[addr-BASE] & 255) == count && word(addr+2) == axis && word(addr+4) == cells,
             String.format("descriptor fields %06X", addr));
    }

    private void longSetup() throws Exception {
        need(immediate(0xc16ade) == 0x5df8, "long descriptor");
        String[] body = {
            "mov r14,0xfe0c", "cmp 0xfe0e,#0x0", "subc r14,#0x1fe0",
            "jmpr cc_ULE,0xc16af6", "mov r6,#0xff", "jmpr cc_UC,0xc16afc",
            "mov r6,0xfe0c", "shr r6,#0x5", "extp 0x380, #0x1", "movb 0x1630,RL6"
        };
        int pc = 0xc16ae2;
        for (String text : body) {
            exact(pc, text);
            pc += at(pc).getLength();
        }
        need(pc == 0xc16b04, "long setup join");
    }

    private void wrapper(List<Integer> calls) throws Exception {
        need(calls.equals(List.of(0xc1550a, 0xc1574c)), "wrapper callers");
        need(immediate(calls.get(0)-4) == 0x5d66 && immediate(calls.get(1)-4) == 0x5d9c,
             "wrapper descriptors");
        for (int pc : calls) exact(pc, "calls 0xc1551c");
        exact(0xc1551c, "mov [-r0],r6");
        exact(0xc1551e, "extp 0x380, #0x1");
        exact(0xc15522, "movbz r13,0x2114");
        exact(0xc15526, "calls 0xc35794");
    }

    @Override public void run() throws Exception {
        need(currentProgram.getExecutableSHA256().equalsIgnoreCase(
            "166bbdd475930e5fc2f15035435505fc999e07d8a2d915595246f45fe0bff59b"), "stock SHA");
        need(getScriptArgs().length == 1, "supply callsites.csv");
        decoder = new PseudoDisassembler(currentProgram);
        rom = getBytes(toAddr(BASE), 0xd0000);
        var csv = new HashMap<Integer, List<Integer>>();
        int csvRows = 0, alternateRows = 0;
        var csvTargets = new HashMap<Integer, Integer>();
        for (String line : Files.readAllLines(Path.of(getScriptArgs()[0]))) {
            String[] fields = line.split(",");
            if (!fields[0].startsWith("FUN_")) continue;
            int target = Integer.parseInt(fields[0].substring(4), 16);
            if (!TARGETS.containsKey(target)) continue;
            int pc = Integer.decode(fields[1]);
            csv.computeIfAbsent(pc, unused -> new ArrayList<>()).add(Integer.decode(fields[3]));
            csvRows++;
            csvTargets.put(pc, target);
        }
        var counts = new TreeMap<Integer, Integer>();
        var lengths = new TreeMap<Integer, Integer>();
        var protectedWords = new HashSet<Integer>();
        var noShortSetup = new TreeSet<Integer>();
        var extra = new TreeSet<Integer>();
        var wrapperCalls = new ArrayList<Integer>();
        for (int i=0; i+4<=rom.length; i+=2) {
            if ((rom[i] & 255) != 0xda) continue;
            int pc = BASE+i;
            int target = ((rom[i+1]&255)<<16) | word(pc+2);
            if (target == 0xc1551c) wrapperCalls.add(pc);
            if (!TARGETS.containsKey(target)) continue;
            exact(pc, String.format("calls 0x%x", target));
            counts.merge(target, 1, Integer::sum);
            int load = pc-4;
            while (load >= pc-24 && word(load) != 0xfce6) load -= 2;
            if (!csv.containsKey(pc)) extra.add(pc);
            if (load < pc-24) {
                noShortSetup.add(pc);
                continue;
            }
            int value = immediate(load);
            for (int address=load+4; address<=pc; address+=2) protectedWords.add(address);
            int cursor = load+4;
            while (cursor < pc) {
                var ins = at(cursor);
                preservesR12(ins);
                cursor += ins.getLength();
            }
            need(cursor == pc, "unaligned call");
            lengths.merge(pc-load, 1, Integer::sum);
            if (csv.containsKey(pc)) {
                var candidates = csv.remove(pc);
                need(csvTargets.get(pc) == target && candidates.get(candidates.size()-1) == value, "CSV mismatch");
                alternateRows += candidates.size()-1;
                if (candidates.size() == 2) checkEarlier(candidates.get(0), load, pc);
            } else {
                need(pc == 0xc43b18 && value == 0x69f4, "unexpected extra local descriptor");
            }
            println(String.format("INTERP %06X -> %06X R12=%04X @%06X", pc, target, value, load));
        }
        need(counts.equals(TARGETS) && csv.isEmpty(), "counts or missing CSV site");
        need(extra.equals(Set.of(0xc16b04,0xc15526,0xc43b18)), "CSV difference");
        need(noShortSetup.equals(Set.of(0xc16b04,0xc15526)), "unexpected long setup");
        need(csvRows == 308 && alternateRows == 29, "CSV candidate rows");
        checkDirectEntries(protectedWords);
        longSetup();
        wrapper(wrapperCalls);
        descriptor(0xc824dc, 4, 0xc010, 0xc01c);
        descriptor(0xc829f4, 5, 0xa6f5, 0xa6fa);
        descriptor(0xc81df8, 70, 0x994e, 0x99da);
        descriptor(0xc81d66, 16, 0x11e7, 0x11f7);
        descriptor(0xc81d9c, 16, 0x11e7, 0x11f7);
        println("INTERP_OK calls=282 short=280 CSV=279 other=2 intermediate=" + checkedBetween
                + " distances=" + lengths);
    }
}
