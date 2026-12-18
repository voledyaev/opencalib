/* Принудительно дизассемблирует с адреса и печатает листинг: адрес, байты,
 * инструкция, функция, вызывающие функции. Для кода, до которого анализ не
 * дошёл (см. docs/REVERSE.md, «Анализ Ghidra покрывает не весь код»).
 *
 * Аргументы через -scriptArgs: <адрес_hex> <число_инструкций> [<адрес> <число> ...]
 * @category opencalib
 */

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class ListAt extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        for (int k = 0; k + 1 < a.length; k += 2) {
            Address addr = toAddr(Long.decode(a[k]));
            int n = Integer.parseInt(a[k + 1]);
            if (getInstructionAt(addr) == null) {
                new DisassembleCommand(addr, null, true).applyTo(currentProgram, monitor);
            }
            Function f = getFunctionContaining(addr);
            println("=== " + addr + "  функция: " + (f == null ? "-" : f.getName() + " " + f.getEntryPoint()));
            if (f != null) {
                StringBuilder sb = new StringBuilder();
                for (Reference r : getReferencesTo(f.getEntryPoint())) sb.append(' ').append(r.getFromAddress());
                println("    вызовы функции из:" + sb);
            }
            Instruction ins = getInstructionAt(addr);
            if (ins == null) println("STOP: cannot decode start " + addr);
            for (int i = 0; i < n && ins != null; i++) {
                StringBuilder hex = new StringBuilder();
                for (byte b : ins.getBytes()) hex.append(String.format("%02x", b & 0xFF));
                println(String.format("%s  %-10s %s", ins.getAddress(), hex, ins));
                // getNext() may jump over undecoded bytes to a distant function.
                // A range listing must decode the physical continuation instead.
                Address na = ins.getAddress().add(ins.getBytes().length);
                Instruction nx = getInstructionAt(na);
                if (nx == null) {
                    new DisassembleCommand(na, null, true).applyTo(currentProgram, monitor);
                    nx = getInstructionAt(na);
                }
                if (nx == null && i + 1 < n) println("STOP: cannot decode continuation " + na);
                ins = nx;
            }
        }
    }
}
