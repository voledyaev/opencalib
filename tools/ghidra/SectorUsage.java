/* Report flash usage per 4 KiB sector.
 *
 * Count instructions, functions and incoming references. A sector lacking both
 * instructions and incoming references may be unused.
 *
 * Write data/re/I444GI04/sector_usage.csv.
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class SectorUsage extends GhidraScript {

    static final long FLASH_BASE = 0xC00000L;
    static final int  SECTOR = 0x1000;      // 4 KiB
    static final int  COUNT  = 832 / 4;     // 208 sectors

    @Override
    public void run() throws Exception {
        int[] instr = new int[COUNT];
        int[] funcs = new int[COUNT];
        int[] refsIn = new int[COUNT];

        Listing l = currentProgram.getListing();

        // Instructions by sector
        InstructionIterator it = l.getInstructions(true);
        while (it.hasNext()) {
            if (monitor.isCancelled()) break;
            Instruction ins = it.next();
            int s = sectorOf(ins.getAddress().getOffset());
            if (s >= 0 && s < COUNT) instr[s]++;
        }

        // Functions
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            int s = sectorOf(f.getEntryPoint().getOffset());
            if (s >= 0 && s < COUNT) funcs[s]++;
        }

        // Count incoming references by walking all references from each instruction.
        it = l.getInstructions(true);
        while (it.hasNext()) {
            if (monitor.isCancelled()) break;
            Instruction ins = it.next();
            for (Reference r : ins.getReferencesFrom()) {
                Address ta = r.getToAddress();
                if (ta == null) continue;
                int s = sectorOf(ta.getOffset());
                if (s >= 0 && s < COUNT) refsIn[s]++;
            }
        }

        String out = System.getProperty("opencalib.out", "data/re/I444GI04");
        new File(out).mkdirs();
        PrintWriter w = new PrintWriter(new FileWriter(out + "/sector_usage.csv"));
        w.println("sector,file_off,phys,instructions,functions,refs_in");
        for (int i = 0; i < COUNT; i++) {
            long off = (long) i * SECTOR;
            w.printf("%d,0x%05X,0x%06X,%d,%d,%d%n",
                    i, off, FLASH_BASE + off, instr[i], funcs[i], refsIn[i]);
        }
        w.close();

        int dead = 0;
        for (int i = 0; i < COUNT; i++) {
            if (instr[i] == 0 && refsIn[i] == 0) dead++;
        }
        println("=== SectorUsage ===");
        println("секторов всего        : " + COUNT);
        println("без кода и без ссылок : " + dead);
        println("записано в            : " + out + "/sector_usage.csv");
    }

    private int sectorOf(long phys) {
        if (phys < FLASH_BASE) return -1;
        return (int) ((phys - FLASH_BASE) / SECTOR);
    }
}
