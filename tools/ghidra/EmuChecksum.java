/* Исполняет процедуру КС ПЗУ самой прошивки в эмуляторе Ghidra и печатает
 * результат рядом с полем КС.
 *
 * Это не пересказ алгоритма, а прогон машинного кода ЭБУ: если реализация
 * в src/opencalib/checksum.py и эмуляция дают одно и то же, алгоритм выведен
 * из прошивки, а не взят на веру.
 *
 * Две вещи модуль C166 эмулятору не даёт, и они доделаны здесь:
 *   - адрес под EXTP модуль выражает служебной операцией segment(), которую
 *     эмулятор не исполняет. Скрипт ведёт состояние EXTP сам (страница и
 *     число оставшихся инструкций) и вычисляет адрес как процессор:
 *     страница << 14 | смещение & 0x3FFF; без EXTP -- через DPP;
 *   - calls внутри процедуры ведут в сторожевой таймер; они перешагиваются.
 *
 * Аргументы через -scriptArgs: <адрес процедуры> <адрес поля КС> [9b1e]
 *   (для I444GI04: 0xC0CB32 0xC8A28A)
 *
 * С третьим аргументом сектор 0xC0F000 в памяти эмулятора заполняется
 * повтором 9b 1e -- так его видит настоящий ЭБУ. Нужно для ранних версий ПО,
 * которые этот сектор суммируют.
 * @category opencalib
 */

import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.Varnode;

public class EmuChecksum extends GhidraScript {
    private long extpPage = -1;
    private int extpLeft = 0;

    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        Address entry = toAddr(Long.decode(a.length > 0 ? a[0] : "0xC0CB32"));
        Address field = toAddr(Long.decode(a.length > 1 ? a[1] : "0xC8A28A"));

        Function f = getFunctionAt(entry);
        if (f == null) {
            println("нет функции по " + entry + " -- сначала DisasmFunc.java");
            return;
        }
        Address stop = getInstructionContaining(f.getBody().getMaxAddress()).getAddress();

        EmulatorHelper emu = new EmulatorHelper(currentProgram);
        try {
            // segment(сегмент, смещение) и c166_reg_offset_addr(регистр, смещение):
            // 16-битный адрес -> физический, как это делает процессор.
            emu.registerCallOtherCallback("segment", new Translate(false));
            emu.registerCallOtherCallback("c166_reg_offset_addr", new Translate(true));
            if (a.length > 2 && a[2].equalsIgnoreCase("9b1e")) {
                byte[] fill = new byte[0x1000];
                for (int i = 0; i < fill.length; i += 2) {
                    fill[i] = (byte) 0x9B;
                    fill[i + 1] = 0x1E;
                }
                emu.writeMemory(toAddr(0xC0F000L), fill);
                println("сектор 0xC0F000 в эмуляторе = 9b 1e ... (как на блоке)");
            }
            emu.writeRegister(emu.getPCRegister(), entry.getOffset());
            emu.writeRegister("r0", 0xFA00);  // пользовательский стек: пролог кладёт r8, r9

            long steps = 0;
            long t0 = System.currentTimeMillis();
            while (!monitor.isCancelled()) {
                Address pc = emu.getExecutionAddress();
                if (pc.equals(stop)) {
                    break;
                }
                Instruction ins = getInstructionAt(pc);
                String m = ins.getMnemonicString().toLowerCase();
                if (m.equals("calls")) {          // сторожевой таймер -- перешагнуть
                    emu.writeRegister(emu.getPCRegister(), ins.getNext().getAddress().getOffset());
                    continue;
                }
                boolean isExtp = m.equals("extp");
                if (isExtp) {
                    // "extp r13, #0x1" или "extp 0x380, #0x1": страница (регистр или
                    // число) и сколько следующих инструкций она действует.
                    java.util.regex.Matcher mt = java.util.regex.Pattern
                            .compile("extp\\s+(\\S+),\\s*#?(0x[0-9a-fA-F]+|\\d+)")
                            .matcher(ins.toString().toLowerCase());
                    if (!mt.find()) {
                        println("не разобран extp: " + ins);
                        return;
                    }
                    String pg = mt.group(1).replace("#", "");
                    Register reg = currentProgram.getRegister(pg);
                    extpPage = (reg != null) ? emu.readRegister(reg).longValue() & 0x3FF
                            : Long.decode(pg);
                    extpLeft = Integer.decode(mt.group(2));
                }
                if (!emu.step(monitor)) {
                    println("эмулятор остановился на " + pc + ": " + emu.getLastError());
                    return;
                }
                if (!isExtp && extpLeft > 0) {
                    extpLeft--;
                }
                steps++;
            }
            long ms = System.currentTimeMillis() - t0;
            // результат -- r4 (младшее слово), r5 (старшее); r8/r9 к rets уже
            // восстановлены из стека
            long lo = emu.readRegister("r4").longValue() & 0xFFFF;
            long hi = emu.readRegister("r5").longValue() & 0xFFFF;
            byte[] fb = getBytes(field, 4);
            int stored = (fb[0] & 0xFF) | ((fb[1] & 0xFF) << 8);
            println(String.format("эмуляция %s: %d инструкций, %d мс", entry, steps, ms));
            println(String.format("сумма32 = 0x%04X%04X, младшие 16 бит = 0x%04X", hi, lo, lo));
            println(String.format("поле КС %s: %02X %02X %02X %02X -> слово 0x%04X  %s",
                    field, fb[0] & 0xFF, fb[1] & 0xFF, fb[2] & 0xFF, fb[3] & 0xFF, stored,
                    stored == lo ? "СОВПАДАЕТ" : "НЕ совпадает"));
        } finally {
            emu.dispose();
        }
    }

    /** Перевод 16-битного адреса в физический под EXTP или через DPP. */
    private class Translate extends BreakCallBack {
        private final boolean sum;

        Translate(boolean sum) {
            this.sum = sum;
        }

        @Override
        public boolean pcodeCallback(PcodeOpRaw op) {
            MemoryState st = emulate.getMemoryState();
            long off = sum ? st.getValue(op.getInput(1)) + st.getValue(op.getInput(2))
                    : st.getValue(op.getInput(2));
            off &= 0xFFFF;
            long phys;
            if (extpLeft > 0) {
                phys = (extpPage << 14) | (off & 0x3FFF);
            } else {
                long dpp = st.getValue(currentProgram.getRegister("DPP" + (off >> 14)));
                phys = ((dpp & 0x3FF) << 14) | (off & 0x3FFF);
            }
            st.setValue(op.getOutput(), phys);
            return true;
        }
    }
}
