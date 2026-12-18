/* Export all disassembled addresses, functions and instructions to a text file.
 *
 * Ghidra omits references for bit operands. Use grep on this listing to find
 * consumers of flag bits (0xfd4c.0x1 etc.) and RAM variables without restarting
 * Ghidra.
 *
 * Pass the output path.
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.io.*;

public class DK1Listing extends GhidraScript {
    public void run() throws Exception {
        PrintWriter w = new PrintWriter(new FileWriter(getScriptArgs()[0]));
        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            Function f = getFunctionContaining(ins.getAddress());
            w.printf("%s %s %s%n", ins.getAddress(), f == null ? "?" : f.getName(), ins.toString().toLowerCase());
        }
        w.close();
    }
}
