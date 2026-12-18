// Independent C166 decoding of fixed-width slots extracted from factory CALLS sites.
// @category opencalib
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public class AuditM74U8GridCalls extends GhidraScript {
    private String validate(PseudoDisassembler decoder, int start, int length,
                            int descriptor, int target) throws Exception {
        int pc = start;
        while (pc < start + length) {
            var ins = decoder.disassemble(toAddr(pc));
            if (ins == null) return "undecoded";
            String actual = ins.toString().toLowerCase();
            int offset = pc - start;
            if (offset == 0) {
                if (!actual.equals("mov r12,#0x" + Integer.toHexString(descriptor))) return "setup";
            } else if (offset == length - 4) {
                if (!actual.equals("calls 0x" + Integer.toHexString(target))) return "target";
            } else {
                // Every instruction before CALLS must be fall-through. The only
                // accepted writes are to coordinate/scratch registers or EXTP state.
                boolean ext = actual.equals("extp 0x380, #0x1");
                boolean move = actual.matches("mov r(13|14|6|7),0x[0-9a-f]+")
                            || actual.equals("mov r13,r8");
                if (!ext && !move) return "intervening";
                if (ins.getFlows().length != 0 || ins.getFallThrough() == null) return "branch";
            }
            pc += ins.getLength();
            if (pc > start + length - 4 && pc < start + length) return "call-boundary";
        }
        return pc == start + length ? "ok" : "end";
    }

    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        if (!currentProgram.getExecutableSHA256().equalsIgnoreCase(args[1]))
            throw new IllegalArgumentException("slot file digest changed");
        var decoder = new PseudoDisassembler(currentProgram);
        List<String> rows = Files.readAllLines(Path.of(args[0]));
        int good = 0, rejected = 0;
        for (int i = 0; i < rows.size(); i++) {
            var fields = rows.get(i).split(" ");
            String verdict = validate(decoder, 32*i, Integer.parseInt(fields[0]),
                Integer.parseInt(fields[1]), Integer.parseInt(fields[2]));
            if (!verdict.equals(fields[3]))
                throw new IllegalStateException("slot "+i+" expected "+fields[3]+" got "+verdict);
            if (verdict.equals("ok")) good++; else rejected++;
        }
        println("M74_U8_CALLS_OK " + good + " " + rejected);
    }
}
