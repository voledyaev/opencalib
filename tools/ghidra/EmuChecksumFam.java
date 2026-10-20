/* Исполняет процедуру КС ПЗУ М73 / М74К (ST10F27x) в эмуляторе Ghidra.
 *
 * Отличия от EmuChecksum.java (М74):
 *   - у М73 проверка поля стоит в самой процедуре: «extp #стр,#1 ; cmp r14,
 *     [поле]». Прямой адрес под EXTP модуль C166 выражает операцией
 *     GetPagedOffset(mem), которую эмулятор не исполняет и EmuChecksum.java
 *     не реализует -- здесь она вычисляется как в процессоре
 *     (страница EXTP << 14 | смещение & 0x3FFF, без EXTP -- через DPP);
 *   - эмуляция идёт до первого rets процедуры, а не до конца тела функции:
 *     у М73 тело включает соседний код;
 *   - сумма 16-битная (add без addc): результат -- r4 (= r14).
 *
 * Аргументы через -scriptArgs: <адрес процедуры> <адрес поля КС>
 *   (I303CE05: 0x1C3C8 0x6A254; I428RF09: 0x1C168 0x7605E)
 * @category opencalib
 */

import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;

public class EmuChecksumFam extends GhidraScript {
    private long extpPage = -1;
    private int extpLeft = 0;

    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        Address entry = toAddr(Long.decode(a[0]));
        Address field = toAddr(Long.decode(a[1]));
        if (getInstructionAt(entry) == null) disassemble(entry);

        EmulatorHelper emu = new EmulatorHelper(currentProgram);
        try {
            emu.registerCallOtherCallback("segment", new Translate(2, -1));
            emu.registerCallOtherCallback("c166_reg_offset_addr", new Translate(1, 2));
            emu.registerCallOtherCallback("GetPagedOffset", new Translate(1, -1));
            emu.writeRegister(emu.getPCRegister(), entry.getOffset());
            emu.writeRegister("r0", 0xFA00);

            long steps = 0;
            long t0 = System.currentTimeMillis();
            Long r14AtCmp = null;
            while (!monitor.isCancelled()) {
                Address pc = emu.getExecutionAddress();
                Instruction ins = getInstructionAt(pc);
                if (ins == null) {
                    disassemble(pc);
                    ins = getInstructionAt(pc);
                }
                String m = ins.getMnemonicString().toLowerCase();
                if (m.equals("rets")) break;
                if (m.equals("calls")) {          // сторожевой таймер -- перешагнуть
                    emu.writeRegister(emu.getPCRegister(), ins.getNext().getAddress().getOffset());
                    continue;
                }
                if (m.equals("cmp") && extpLeft > 0) {
                    r14AtCmp = emu.readRegister("r14").longValue() & 0xFFFF;
                }
                boolean isExtp = m.equals("extp");
                if (isExtp) {
                    java.util.regex.Matcher mt = java.util.regex.Pattern
                            .compile("extp\\s+(\\S+),\\s*#?(0x[0-9a-fA-F]+|\\d+)")
                            .matcher(ins.toString().toLowerCase());
                    if (!mt.find()) {
                        println("не разобран extp: " + ins);
                        return;
                    }
                    String pg = mt.group(1).replace("#", "");
                    Register reg = currentProgram.getRegister(pg);
                    extpPage = (reg != null) ? emu.readRegister(reg).longValue() & 0x3FF : Long.decode(pg);
                    extpLeft = Integer.decode(mt.group(2));
                }
                if (!emu.step(monitor)) {
                    println("эмулятор остановился на " + pc + ": " + emu.getLastError());
                    return;
                }
                if (!isExtp && extpLeft > 0) extpLeft--;
                steps++;
            }
            long ms = System.currentTimeMillis() - t0;
            long r4 = emu.readRegister("r4").longValue() & 0xFFFF;
            byte[] fb = getBytes(field, 4);
            int stored = (fb[0] & 0xFF) | ((fb[1] & 0xFF) << 8);
            println(String.format("эмуляция %s: %d инструкций, %d мс", entry, steps, ms));
            println(String.format("сумма16 (r4) = 0x%04X%s", r4,
                    r14AtCmp == null ? "" : String.format(", r14 при cmp с полем = 0x%04X", r14AtCmp)));
            println(String.format("поле КС %s: %02X %02X %02X %02X -> слово 0x%04X  %s",
                    field, fb[0] & 0xFF, fb[1] & 0xFF, fb[2] & 0xFF, fb[3] & 0xFF, stored,
                    stored == r4 ? "СОВПАДАЕТ" : "НЕ совпадает"));
        } finally {
            emu.dispose();
        }
    }

    /** 16-битный адрес -> физический под EXTP или через DPP. a, b -- входы-слагаемые. */
    private class Translate extends BreakCallBack {
        private final int a, b;

        Translate(int a, int b) {
            this.a = a;
            this.b = b;
        }

        @Override
        public boolean pcodeCallback(PcodeOpRaw op) {
            MemoryState st = emulate.getMemoryState();
            long off = st.getValue(op.getInput(a)) + (b >= 0 ? st.getValue(op.getInput(b)) : 0);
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
