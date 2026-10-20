/* Линейный листинг диапазона с принудительным дизассемблированием.
 * Зачем: часть кода (ветви switch, функции, вызываемые только из
 * недоразобранного кода) анализом не покрыта; здесь каждое место без
 * инструкции дизассемблируется по месту, без следования потоку, чтобы
 * увидеть ровно этот участок. Запускать с -readOnly: проект не меняется.
 * Аргументы: <start_hex> <число_инструкций> [<start_hex> <n> ...]
 * @category opencalib
 */
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;

public class DK2Dis extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        Listing l = currentProgram.getListing();
        for (int k = 0; k + 1 < a.length; k += 2) {
            Address p = toAddr(Long.decode(a[k]));
            int n = Integer.parseInt(a[k + 1]);
            println("=== " + p);
            for (int i = 0; i < n; i++) {
                Instruction ins = l.getInstructionAt(p);
                if (ins == null) {
                    new DisassembleCommand(new AddressSet(p), new AddressSet(p), false)
                            .applyTo(currentProgram, monitor);
                    ins = l.getInstructionAt(p);
                }
                if (ins == null) {
                    println(String.format("%s  ?? %02x", p, getByte(p) & 0xff));
                    p = p.add(1);
                    continue;
                }
                StringBuilder hb = new StringBuilder();
                for (byte b : ins.getBytes()) hb.append(String.format("%02x", b));
                println(String.format("%s  %-10s %s", p, hb, ins));
                p = p.add(ins.getLength());
            }
        }
    }
}
