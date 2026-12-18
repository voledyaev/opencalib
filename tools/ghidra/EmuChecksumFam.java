/* Run M73 / M74K (ST10F27x) ROM checksum routines in Ghidra.
 *
 * Unlike M74 EmuChecksum.java, M73 checks the field inside the routine with extp
 * #page,#1 then cmp r14,[field]. The emulator and EmuChecksum.java lack
 * GetPagedOffset(mem) for direct EXTP addresses. Implement the processor's bitwise OR
 * of page << 14 and offset & 0x3FFF, using DPP outside EXTP.
 *
 * Stop at the first rets because the M73 function body includes adjacent code. The
 * 16-bit sum uses add without addc and returns r4 (= r14).
 *
 * -scriptArgs <routine_address> <checksum_address> (I303CE05 uses 0x1C3C8 0x6A254 and
 * I428RF09 uses 0x1C168 0x7605E).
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
                if (m.equals("calls")) {          // Step over the watchdog.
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

    /** Translate a 16-bit address via EXTP or DPP. Inputs a and b are addends. */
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
