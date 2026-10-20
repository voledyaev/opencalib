/* Выводит дизассемблер диапазона.
 * Аргументы через -scriptArgs: <start_hex> <count>
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;

public class Disasm extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        long start = (a.length > 0) ? Long.decode(a[0]) : 0xC002A2L;
        int count = (a.length > 1) ? Integer.parseInt(a[1]) : 60;

        AddressSpace sp = currentProgram.getAddressFactory().getDefaultAddressSpace();
        Address addr = sp.getAddress(start);
        Listing l = currentProgram.getListing();

        println(String.format("=== disasm 0x%06X, %d инструкций ===", start, count));
        Instruction ins = l.getInstructionAt(addr);
        if (ins == null) {
            println("нет инструкции по этому адресу (не дизассемблировано)");
            return;
        }
        for (int i = 0; i < count && ins != null; i++) {
            StringBuilder refs = new StringBuilder();
            for (Reference r : ins.getReferencesFrom()) {
                refs.append("  -> ").append(r.getToAddress())
                    .append("(").append(r.getReferenceType()).append(")");
            }
            println(String.format("%s  %-38s %s",
                    ins.getAddress(), ins.toString(), refs));
            ins = ins.getNext();
        }
    }
}
