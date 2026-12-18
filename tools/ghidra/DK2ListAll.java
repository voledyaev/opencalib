/* Export addresses, functions, bytes and instructions to a text file.
 *
 * Ghidra references miss [rX+#off] and register base accesses. The listing supports
 * grep searches and exposes gaps in coverage.
 *
 * Pass the output path.
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.io.*;

public class DK2ListAll extends GhidraScript {
    @Override
    public void run() throws Exception {
        String out = getScriptArgs()[0];
        try (PrintWriter w = new PrintWriter(new BufferedWriter(new FileWriter(out)))) {
            InstructionIterator it = currentProgram.getListing().getInstructions(true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                Function f = getFunctionContaining(ins.getAddress());
                StringBuilder hb = new StringBuilder();
                for (byte b : ins.getBytes()) hb.append(String.format("%02x", b));
                w.printf("%s\t%s\t%s\t%s%n", ins.getAddress(),
                        f == null ? "-" : f.getName(), hb, ins);
            }
        }
    }
}
