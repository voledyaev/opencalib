/* Поиск инструкций по тексту операнда, с пометкой действующего extp.
 *
 * Зачем: ссылки Ghidra для C166 ненадёжны в обе стороны. После
 * `extp 0x380,#1` модуль приписывает RAM-адрес (0xE0xxxx) и следующей
 * инструкции тоже, хотя extp действует ровно на одну (ловушка из
 * REVERSE.md), а смещения `[rX+#off]` в ссылки не попадают вовсе. Поэтому
 * ищем по тексту операнда и сами решаем, через что идёт обращение:
 * EXTP — страница из extp (0x380 = RAM 0xE00000), иначе — DPP по старшим
 * битам 16-битного адреса.
 *
 * Аргументы: <regex> [<regex> ...] — регулярные выражения по тексту
 * инструкции, без учёта регистра (например "0x1c34\\b").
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
        // Сколько инструкций ещё под действием extp, и его страница.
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
                // "extp 0x380, #0x1": страница и число инструкций.
                String[] parts = t.substring(m.length()).split(",");
                extpPage = parts[0].trim();
                extpLeft = Integer.decode(parts[parts.length - 1].trim().replace("#", ""));
            }
        }
    }
}
