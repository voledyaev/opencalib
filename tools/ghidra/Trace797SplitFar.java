// Decode bounded instruction streams beginning at each literal operand on its own ROM.
// @category opencalib
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.*;

public class Trace797SplitFar extends GhidraScript {
    private PseudoDisassembler decoder;
    private String trace(int low, int high) throws Exception {
        int second = Math.max(low, high);
        int live = 0;
        for (int pc = Math.min(low, high); pc < second + 64;) {
            PseudoInstruction i = decoder.disassemble(toAddr(pc));
            if (i == null) return pc + " decode 0";
            String mn = i.getMnemonicString().toLowerCase(Locale.ROOT);
            byte[] b = i.getBytes();
            if (pc == low || pc == high) {
                int reg = pc == low ? 12 : 13;
                if (!mn.equals("mov") || b.length != 4 || (b[0]&255) != 0xe6
                     || (b[1]&255) != 0xf0+reg) return pc + " operand 0";
                live |= 1 << reg;
            } else if (i.getFlowType().isCall()) {
                if (pc < second) return pc + " earlier_call 0";
                if (!mn.equals("calls") || b.length != 4 || (b[0]&255)!=0xda)
                    return pc + " other_call 0";
                int target = ((b[1]&255)<<16) | ((b[3]&255)<<8) | (b[2]&255);
                return pc + " bound " + target;
            } else if (i.getFlowType().isJump() || i.getFlowType().isTerminal() || !i.getFlowType().hasFallthrough()) {
                return pc + " control_flow 0";
            } else if (mn.equals("extp") && (b[0]&255)==0xd7 && (b[1]&255)==0x40) {
                // Verified only for the single following data operation.
                PseudoInstruction next = decoder.disassemble(toAddr(pc + b.length));
                if (next == null || !next.getMnemonicString().toLowerCase(Locale.ROOT).startsWith("mov"))
                    return pc + " prefix 0";
            } else if (Set.of("mov", "movbz", "movbs").contains(mn)) {
                String dest = i.getDefaultOperandRepresentation(0).toLowerCase(Locale.ROOT);
                if (!dest.matches("r([0-9]|1[0-5])")) return pc + " other_destination 0";
                int reg = Integer.parseInt(dest.substring(1));
                if ((live & (1 << reg)) != 0) return pc + " overwrite 0";
                // Stop on pointer postincrement / predecrement, even if destination is unrelated.
                String source = i.getDefaultOperandRepresentation(1);
                if (source.contains("+]") || source.contains("[-")) return pc + " side_effect 0";
            } else {
                return pc + " outside_subset 0";
            }
            if (pc < second && pc + b.length > second) return pc + " offcut 0";
            pc += b.length;
        }
        return (second + 64) + " limit 0";
    }
    private void controls() throws Exception {
        int pc = 0x29a5a;
        byte[] original = getBytes(toAddr(pc), 12);
        try {
            for (boolean reverse : new boolean[]{false, true}) {
                byte[] changed = original.clone();
                System.arraycopy(original, reverse ? 4 : 0, changed, 0, 4);
                System.arraycopy(original, 8, changed, 4, 4);
                System.arraycopy(original, reverse ? 0 : 4, changed, 8, 4);
                setBytes(toAddr(pc), changed);
                int lo = reverse ? pc + 8 : pc, hi = reverse ? pc : pc + 8;
                if (!trace(lo,hi).equals(0x29a6e + " bound " + 0x231f0))
                    throw new Exception("split control " + reverse);
                // Inject a second write to the live half before the other half is loaded.
                System.arraycopy(changed, 0, changed, 4, 4);
                setBytes(toAddr(pc), changed);
                if (!trace(lo,hi).equals((pc + 4) + " overwrite 0"))
                    throw new Exception("overwrite control " + reverse);
            }
        } finally {
            setBytes(toAddr(pc), original);
        }
        println("SPLIT_CONTROLS 4");
    }
    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
            .digest(getBytes(toAddr(0),0xd0000)));
        if (!sha.equals(args[0])) throw new Exception("factory SHA");
        decoder = new PseudoDisassembler(currentProgram);
        if (args.length == 3) controls();
        for (String line : Files.readAllLines(Path.of(args[1]))) {
            String[] cols = line.split(" ");
            int low = Integer.parseInt(cols[0]), high = Integer.parseInt(cols[1]);
            println("FARTRACE " + low + " " + high + " " + trace(low, high));
        }
    }
}
