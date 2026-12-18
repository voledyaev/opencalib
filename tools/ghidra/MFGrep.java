/* Search operand text and mark the current extp context.
 *
 * Ghidra's C166 references can incorrectly apply RAM (0xE0xxxx) to an extra
 * instruction after `extp 0x380,#1`, which only applies once (see REVERSE.md). They
 * also omit `[rX+#off]`. Resolve addresses from the extp page (0x380 = RAM 0xE00000)
 * or the DPP selected by the high bits of a 16-bit address.
 *
 * Pass <regex> [<regex> ...] for case-insensitive matching on instruction text, e.g.
 * "0x1c34\b".
 * @category opencalib
 */

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.util.regex.Pattern;

public class MFGrep extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        Pattern[] ps = new Pattern[args.length];
        for (int i = 0; i < args.length; i++) ps[i] = Pattern.compile(args[i], Pattern.CASE_INSENSITIVE);
        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        // Remaining instructions under extp and the current page.
        int extpLeft = 0; String extpPage = "";
        while (it.hasNext() && !monitor.isCancelled()) {
            Instruction ins = it.next();
            String t = ins.toString();
            String mode = extpLeft > 0 ? "EXTP " + extpPage : "DPP";
            for (Pattern p : ps) {
                if (p.matcher(t).find()) {
                    Function f = getFunctionContaining(ins.getAddress());
                    println(String.format("%s  %-12s %-36s %s", ins.getAddress(),
                            f == null ? "?" : f.getName(), t, mode));
                    break;
                }
            }
            if (extpLeft > 0) extpLeft--;
            String m = ins.getMnemonicString().toLowerCase();
            if (m.startsWith("extp") || m.startsWith("exts")) {
                // "extp 0x380, #0x1" specifies the page and instruction count.
                String[] parts = t.substring(m.length()).split(",");
                extpPage = parts[0].trim();
                extpLeft = Integer.decode(parts[parts.length - 1].trim().replace("#", ""));
            }
        }
    }
}
