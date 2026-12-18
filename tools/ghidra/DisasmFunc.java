/* Disassemble missed code and create a function there.
 *
 * Analysis from interrupt vectors leaves routines called only from uncovered code
 * classified as data. The ROM checksum routine at 0xC0CB32 on I444GI04 went
 * undetected for three passes.
 *
 * -scriptArgs <hex_address> [<hex_address> ...]
 * @category opencalib
 */

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class DisasmFunc extends GhidraScript {
    @Override
    public void run() throws Exception {
        for (String s : getScriptArgs()) {
            Address a = toAddr(Long.decode(s));
            new DisassembleCommand(a, null, true).applyTo(currentProgram, monitor);
            Function f = getFunctionAt(a);
            if (f == null) {
                new CreateFunctionCmd(a).applyTo(currentProgram, monitor);
                f = getFunctionAt(a);
            }
            println(a + ": " + (f == null ? "функция не создана" : f.getName() + " " + f.getBody()));
        }
    }
}
