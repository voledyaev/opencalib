/* Ищет инструкции со скалярным операндом из списка, печатает контекст.
 * -scriptArgs <before> <after> <hex>...
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import java.util.*;

public class FindScalar extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        int before = Integer.parseInt(a[0]), after = Integer.parseInt(a[1]);
        Set<Long> want = new HashSet<>();
        for (int i = 2; i < a.length; i++) want.add(Long.decode(a[i]));
        Listing l = currentProgram.getListing();
        InstructionIterator it = l.getInstructions(true);
        while (it.hasNext() && !monitor.isCancelled()) {
            Instruction ins = it.next();
            boolean hit = false; long hv = 0;
            for (int op = 0; op < ins.getNumOperands(); op++)
                for (Object o : ins.getOpObjects(op))
                    if (o instanceof Scalar && want.contains(((Scalar) o).getUnsignedValue())) { hit = true; hv = ((Scalar) o).getUnsignedValue(); }
            if (!hit) continue;
            Function f = getFunctionContaining(ins.getAddress());
            println(String.format("### 0x%X in %s @ %s", hv, f == null ? "?" : f.getName(), ins.getAddress()));
            Instruction c = ins;
            for (int i = 0; i < before && c.getPrevious() != null; i++) c = c.getPrevious();
            for (int i = 0; i < before + after + 1 && c != null; i++) {
                println(String.format("  %s %s %s", c.getAddress(), c.getAddress().equals(ins.getAddress()) ? ">" : " ", c));
                c = c.getNext();
            }
        }
    }
}
