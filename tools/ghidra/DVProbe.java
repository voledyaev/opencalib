/* Check candidate diagnostic flags and thresholds.
 *
 * Show disassembly around each read to distinguish threshold comparisons, flag writes
 * and emergency mode conditions.
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;

public class DVProbe extends GhidraScript {

    // Candidate read sites (instruction address, label).
    static final long[][] SITES = {
        {0xC22890L, 0x80402L},   // cmpb comparison
        {0xC35196L, 0x80310L},   // movb
        {0xC18732L, 0x800F1L},   // movbz
        {0xC36CE6L, 0x80812L},   // movb
        {0xC32946L, 0x894F0L},   // movb near 0x894FE
        {0xC32A08L, 0x894F0L},
        {0xC4377AL, 0x89522L},   // Near 0x8950E
    };

    static final int BEFORE = 10, AFTER = 16;

    @Override
    public void run() throws Exception {
        AddressSpace sp = currentProgram.getAddressFactory().getDefaultAddressSpace();
        Listing l = currentProgram.getListing();

        for (long[] site : SITES) {
            Address at = sp.getAddress(site[0]);
            println("");
            println("################################################################");
            println(String.format("### точка чтения 0x%06X  (калибровка file 0x%05X)",
                    site[0], site[1]));
            Function f = getFunctionContaining(at);
            println("### функция: " + (f == null ? "?" : f.getName() + " @ " + f.getEntryPoint()));
            println("################################################################");

            // Walk backwards.
            Instruction ins = l.getInstructionAt(at);
            if (ins == null) { println("  нет инструкции"); continue; }
            Instruction cur = ins;
            for (int i = 0; i < BEFORE && cur.getPrevious() != null; i++) {
                cur = cur.getPrevious();
            }
            for (int i = 0; i < BEFORE + AFTER && cur != null; i++) {
                String mark = cur.getAddress().equals(at) ? " <<<<<<" : "";
                StringBuilder rf = new StringBuilder();
                for (Reference r : cur.getReferencesFrom()) {
                    if (r.getToAddress() != null && r.getReferenceType().isData()) {
                        rf.append(" ->").append(r.getToAddress());
                    }
                }
                println(String.format("  %s  %-40s%s%s",
                        cur.getAddress(), cur.toString(), rf, mark));
                cur = cur.getNext();
            }
        }
    }
}
