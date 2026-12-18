/* Export the program listing with addresses, bytes, instructions and owning
 * functions.
 *
 * Search operand text for calibration consumers ([rX+#off], extp context).
 * getScalar() misses offsets in indirect operands (REVERSE.md). A single export
 * supports text and byte searches without restarting Ghidra.
 *
 * Pass the output path.
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.io.*;

public class ADSListing extends GhidraScript {
    @Override
    public void run() throws Exception {
        String out = getScriptArgs()[0];
        try (PrintWriter w = new PrintWriter(new FileWriter(out))) {
            InstructionIterator it = currentProgram.getListing().getInstructions(true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                Function f = getFunctionContaining(ins.getAddress());
                StringBuilder hb = new StringBuilder();
                for (byte b : ins.getBytes()) hb.append(String.format("%02x", b & 0xff));
                w.printf("%s\t%s\t%s\t%s%n", ins.getAddress(), hb, ins,
                        f == null ? "-" : f.getName());
            }
        }
    }
}
