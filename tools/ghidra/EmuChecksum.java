/* Run the firmware ROM checksum routine in Ghidra and print the result beside the
 * stored field.
 *
 * Compare actual ECU instructions with src/opencalib/checksum.py to check the
 * algorithm independently.
 *
 * The emulator lacks the C166 segment() operation. Track EXTP page and duration and
 * calculate (page << 14) or (offset & 0x3FFF) using bitwise OR. Use DPP outside EXTP.
 * Step over watchdog calls in the routine.
 *
 * -scriptArgs <routine_address> <checksum_address> [9b1e] (I444GI04 uses 0xC0CB32
 * 0xC8A28A).
 *
 * The optional third argument fills sector 0xC0F000 in emulator memory with repeating
 * 9b 1e, matching the ECU read. Early versions include this sector in their sums.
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
            // segment(segment, offset) and c166_reg_offset_addr(register, offset)
            // translate 16-bit addresses as the processor does.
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
            emu.writeRegister("r0", 0xFA00);  // User stack for the prologue saving r8 and r9.

            long steps = 0;
            long t0 = System.currentTimeMillis();
            while (!monitor.isCancelled()) {
                Address pc = emu.getExecutionAddress();
                if (pc.equals(stop)) {
                    break;
                }
                Instruction ins = getInstructionAt(pc);
                String m = ins.getMnemonicString().toLowerCase();
                if (m.equals("calls")) {          // Step over the watchdog.
                    emu.writeRegister(emu.getPCRegister(), ins.getNext().getAddress().getOffset());
                    continue;
                }
                boolean isExtp = m.equals("extp");
                if (isExtp) {
                    // "extp r13, #0x1" or "extp 0x380, #0x1" specifies the page
                    // (register or literal) and number of following instructions affected.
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
            // Result in r4 (low word) and r5 (high word). By rets the stack
            // has already restored r8/r9.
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

    /** Translate a 16-bit address via EXTP or DPP. */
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
