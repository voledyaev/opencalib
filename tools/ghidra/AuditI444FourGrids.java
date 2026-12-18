// Decode the factory grid helper and the ordinary selected-result paths.
// @category opencalib
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import java.util.Map;

public class AuditI444FourGrids extends GhidraScript {
    @Override public void run() throws Exception {
        if (!currentProgram.getExecutableSHA256().equalsIgnoreCase(
              "166bbdd475930e5fc2f15035435505fc999e07d8a2d915595246f45fe0bff59b"))
            throw new IllegalArgumentException("requires stock I444GI04");
        var decoder = new PseudoDisassembler(currentProgram);
        var expected = Map.ofEntries(
            Map.entry(0xc16072, "mulu r12,r8"), Map.entry(0xc1608a, "movb RL6,[r2+#0x1]"),
            Map.entry(0xc160ae, "jmpr cc_SGE,0xc160c4"), Map.entry(0xc160b0, "movbs r12,RL6"),
            Map.entry(0xc160de, "jmpr cc_SGE,0xc160f4"), Map.entry(0xc16114, "jmpr cc_SGE,0xc1612a"),
            Map.entry(0xc14580, "movbs r1,RL6"), Map.entry(0xc1592c, "movbs r1,RL6"),
            Map.entry(0xc145b0, "movb 0x133a,RL6"), Map.entry(0xc1595c, "movb 0x133a,RL6"));
        int checked = 0;
        int[][] spans = {{0xc16022,0xc16142},{0xc144aa,0xc1461c},{0xc15876,0xc15964}};
        for (int[] span : spans) {
            for (int pc=span[0]; pc<span[1];) {
                var ins=decoder.disassemble(toAddr(pc));
                if (ins==null) throw new IllegalStateException("decode at "+Integer.toHexString(pc));
                if (expected.containsKey(pc)) {
                    if (!expected.get(pc).equals(ins.toString()))
                        throw new IllegalStateException("unexpected instruction at "+Integer.toHexString(pc));
                    checked++;
                }
                println(String.format("GRID %06X %s",pc,ins));
                pc+=ins.getLength();
            }
        }
        if (checked != expected.size()) throw new IllegalStateException("missing evidence");
        println("FOUR_GRIDS_OK");
    }
}
