/* Ищет код, работающий с массивом мониторов и таблицей DTC.
 *
 * 16-битные адреса в окне DPP2 (file 0x88000-0x8BFFF -> 0x8000-0xBFFF):
 *   массив мониторов 0x894EF -> 0x94EF  (48 байт)
 *   таблица DTC      0x89572 -> 0x9572  (455 x u16)
 *
 * Цель: найти функции, которые касаются ОБОИХ регионов -- они и связывают
 * индекс монитора с кодом неисправности.
 *
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import java.util.*;

public class MIRefs extends GhidraScript {

    static final int MON_LO = 0x94EF, MON_HI = 0x9530;
    static final int DTC_LO = 0x9572, DTC_HI = 0x9900;

    @Override
    public void run() throws Exception {
        Listing l = currentProgram.getListing();
        Map<String, Set<String>> fnMon = new TreeMap<>();
        Map<String, Set<String>> fnDtc = new TreeMap<>();
        List<String> monLines = new ArrayList<>();

        InstructionIterator it = l.getInstructions(true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            Function f = getFunctionContaining(ins.getAddress());
            String fn = (f == null) ? "?" : f.getName();

            for (int i = 0; i < ins.getNumOperands(); i++) {
                long v = -1;
                Scalar s = ins.getScalar(i);
                if (s != null) v = s.getUnsignedValue();
                // операнды вида [rX + #imm]
                if (v < 0) {
                    for (Object rep : ins.getDefaultOperandRepresentationList(i)) {
                        if (rep instanceof Scalar) {
                            v = ((Scalar) rep).getUnsignedValue();
                            break;
                        }
                    }
                }
                if (v < 0) continue;

                if (v >= MON_LO && v < MON_HI) {
                    fnMon.computeIfAbsent(fn, k -> new TreeSet<>())
                         .add(String.format("0x%04X", v));
                    monLines.add(String.format("%s  %-44s [%s]",
                            ins.getAddress(), ins.toString(), fn));
                }
                if (v >= DTC_LO && v < DTC_HI) {
                    fnDtc.computeIfAbsent(fn, k -> new TreeSet<>())
                         .add(String.format("0x%04X", v));
                }
            }
        }

        println("=== обращения к МАССИВУ МОНИТОРОВ (0x94EF..) ===");
        for (String s : monLines) println("  " + s);

        println("");
        println("=== функции, читающие массив мониторов ===");
        for (Map.Entry<String, Set<String>> e : fnMon.entrySet())
            println("  " + e.getKey() + " : " + e.getValue());

        println("");
        println("=== функции, читающие таблицу DTC (0x9572..) ===");
        for (Map.Entry<String, Set<String>> e : fnDtc.entrySet())
            println("  " + e.getKey() + " : " + e.getValue().size() + " адресов " + e.getValue());

        println("");
        println("=== ПЕРЕСЕЧЕНИЕ (касаются обоих регионов) ===");
        Set<String> both = new TreeSet<>(fnMon.keySet());
        both.retainAll(fnDtc.keySet());
        if (both.isEmpty()) println("  пересечения нет");
        for (String fn : both)
            println("  " + fn + "  mon=" + fnMon.get(fn) + "  dtc=" + fnDtc.get(fn));
    }
}
