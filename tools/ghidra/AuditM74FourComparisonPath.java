// Decode the selected caller path between the grid result store and its threshold consumer.
//@category OpenCalib
import com.google.gson.JsonArray;
import com.google.gson.JsonParser;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Locale;
import java.util.regex.Pattern;

public class AuditM74FourComparisonPath extends GhidraScript {
    private static final Pattern LOCAL = Pattern.compile(
        "^mov(b)? \\[r0(?:\\+#0x([0-9a-f]+))?\\],.*");

    private void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalArgumentException(message);
        }
    }

    private boolean reaches(PseudoInstruction instruction, long next) {
        var address = toAddr(next);
        return address.equals(instruction.getFallThrough()) ||
            (!instruction.getFlowType().isCall() && Arrays.asList(instruction.getFlows()).contains(address));
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        long call = Long.decode(args[0]);
        String family = args[1];
        int slot = family.equals("byte") ? 1 : 2;
        int width = slot;
        JsonArray blocks;
        try (var reader = Files.newBufferedReader(Path.of(args[2]))) {
            blocks = JsonParser.parseReader(reader).getAsJsonObject().getAsJsonObject(family)
                .getAsJsonArray("blocks");
        }
        var decoder = new PseudoDisassembler(currentProgram);
        int count = 0;
        int calls = 0;
        for (int b = 0; b < blocks.size() - 1; b++) {
            var block = blocks.get(b).getAsJsonArray();
            long pc = call + block.get(0).getAsInt();
            long end = call + block.get(1).getAsInt();
            while (pc < end) {
                var instruction = decoder.disassemble(toAddr(pc));
                require(instruction != null, "decode at " + toAddr(pc));
                String asm = instruction.toString().toLowerCase(Locale.ROOT);
                var dest = LOCAL.matcher(asm);
                if (dest.matches()) {
                    int offset = dest.group(2) == null ? 0 : Integer.parseInt(dest.group(2), 16);
                    int size = dest.group(1) == null ? 2 : 1;
                    require(offset + size <= slot || offset >= slot + width, "local overwritten " + asm);
                }
                require(!asm.matches("^[a-z]+ r0,.*") && !asm.contains("[-r0]") &&
                    !asm.contains("[r0+]"), "frame moved " + asm);
                count++;
                if (instruction.getFlowType().isCall()) {
                    calls++;
                }
                pc += instruction.getLength();
                require(pc <= end, "instruction boundary at " + toAddr(pc));
                long next = pc == end ? call + blocks.get(b + 1).getAsJsonArray().get(0).getAsInt() : pc;
                require(reaches(instruction, next), "missing edge to " + toAddr(next));
            }
        }
        require(count == (family.equals("byte") ? 172 : 165) && calls == 3, "unexpected path size");
        println("Verified " + count + " instructions and " + calls + " call fall-throughs for " + family);
    }
}
