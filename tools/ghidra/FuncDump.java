/* Листинг функции, содержащей адрес, и список её вызывающих.
 * Аргументы через -scriptArgs: <адрес_hex> [<адрес_hex> ...]
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;

public class FuncDump extends GhidraScript {
    @Override
    public void run() throws Exception {
        for (String s : getScriptArgs()) {
            Address a = toAddr(Long.decode(s));
            Function f = getFunctionContaining(a);
            if (f == null) {
                println("=== " + a + ": функции нет, листинг 80 инструкций от адреса");
                Instruction ins = getInstructionAt(a);
                for (int i = 0; i < 80 && ins != null; i++, ins = ins.getNext()) {
                    println(String.format("%s  %s", ins.getAddress(), ins));
                }
                continue;
            }
            println("=== " + f.getName() + " @ " + f.getEntryPoint() + "  тело " + f.getBody());
            for (Reference r : getReferencesTo(f.getEntryPoint())) {
                Function c = getFunctionContaining(r.getFromAddress());
                println("    вызывается из " + r.getFromAddress() + " ("
                        + (c == null ? "?" : c.getName()) + ") " + r.getReferenceType());
            }
            InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                StringBuilder refs = new StringBuilder();
                for (Reference r : ins.getReferencesFrom()) {
                    refs.append("  -> ").append(r.getToAddress());
                }
                println(String.format("%s  %-40s%s", ins.getAddress(), ins, refs));
            }
        }
    }
}
