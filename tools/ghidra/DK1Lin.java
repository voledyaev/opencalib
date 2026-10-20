/* Линейный дизассемблер диапазона с обходом неизвестной модулю C166 формы
 * JMPA (байты EA c1 lo hi: младший бит второго байта — признак
 * предсказания перехода у ядра C166SV2). Модуль на ней останавливается,
 * и всё, что за ней, остаётся неразобранным — так «обрезаны» FUN_c2d246 и
 * хвост регулятора λ. Скрипт в памяти (без сохранения, запускать с
 * -readOnly) снимает этот бит и печатает листинг; переход помечается '*'.
 * Аргументы: <start_hex> <end_hex>
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;

public class DK1Lin extends GhidraScript {
    public void run() throws Exception {
        long s = Long.decode(getScriptArgs()[0]), e = Long.decode(getScriptArgs()[1]);
        Memory mem = currentProgram.getMemory();
        Listing l = currentProgram.getListing();
        java.util.Set<Long> patched = new java.util.HashSet<>();
        for (long a = s; a < e; a += 2) {
            Address ad = toAddr(a);
            if ((mem.getByte(ad) & 0xFF) == 0xEA && (mem.getByte(toAddr(a + 1)) & 1) == 1) {
                l.clearCodeUnits(ad, toAddr(a + 3), false);
                mem.setByte(toAddr(a + 1), (byte) (mem.getByte(toAddr(a + 1)) & 0xFE));
                patched.add(a);
            }
        }
        l.clearCodeUnits(toAddr(s), toAddr(e), false);
        long a = s;
        while (a < e) {
            Address ad = toAddr(a);
            Instruction ins = l.getInstructionAt(ad);
            if (ins == null) { disassemble(ad); ins = l.getInstructionAt(ad); }
            if (ins == null) { println(String.format("%06x  ??", a)); a += 2; continue; }
            println(String.format("%06x%s %s", a, patched.contains(a) ? "*" : " ", ins.toString()));
            a += ins.getLength();
        }
    }
}
