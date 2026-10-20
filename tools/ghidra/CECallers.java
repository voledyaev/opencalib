/* Находит вызывающих заданную функцию и показывает контекст вызова.
 * Аргументы: -postScript CECallers.java 0xC3905E [строк_контекста]
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;

public class CECallers extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        long target = Long.decode(a[0]);
        int ctx = a.length > 1 ? Integer.parseInt(a[1]) : 12;

        AddressSpace sp = currentProgram.getAddressFactory().getDefaultAddressSpace();
        Address ta = sp.getAddress(target);
        Listing l = currentProgram.getListing();

        println(String.format("=== вызывающие 0x%06X ===", target));

        ReferenceIterator it = currentProgram.getReferenceManager()
                .getReferencesTo(ta);
        int n = 0;
        while (it.hasNext()) {
            Reference r = it.next();
            if (!r.getReferenceType().isCall()) continue;
            Address from = r.getFromAddress();
            Function f = getFunctionContaining(from);
            println(String.format("%n--- вызов из %s  (функция %s) ---",
                    from, f == null ? "?" : f.getName()));

            // контекст: несколько инструкций до вызова
            Instruction ins = l.getInstructionAt(from);
            java.util.List<Instruction> before = new java.util.ArrayList<>();
            Instruction cur = ins;
            for (int i = 0; i < ctx && cur != null; i++) {
                cur = cur.getPrevious();
                if (cur != null) before.add(0, cur);
            }
            for (Instruction b : before) {
                println("   " + b.getAddress() + "  " + b.toString());
            }
            println(" > " + ins.getAddress() + "  " + ins.toString());
            n++;
            if (n >= 8) { println("... (обрезано)"); break; }
        }
        if (n == 0) println("прямых вызовов не найдено");
    }
}
