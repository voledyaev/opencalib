/* Принудительно дизассемблирует код, до которого анализ не дошёл, и
 * создаёт там функцию.
 *
 * Зачем: анализ идёт от векторов прерываний, и всё, что вызывается только
 * из недоразобранного кода, остаётся данными. Так процедура КС ПЗУ
 * (0xC0CB32 у I444GI04) пролежала неразобранной три захода подряд.
 *
 * Аргументы через -scriptArgs: <адрес_hex> [<адрес_hex> ...]
 * @category opencalib
 */

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class DisasmFunc extends GhidraScript {
    @Override
    public void run() throws Exception {
        for (String s : getScriptArgs()) {
            Address a = toAddr(Long.decode(s));
            new DisassembleCommand(a, null, true).applyTo(currentProgram, monitor);
            Function f = getFunctionAt(a);
            if (f == null) {
                new CreateFunctionCmd(a).applyTo(currentProgram, monitor);
                f = getFunctionAt(a);
            }
            println(a + ": " + (f == null ? "функция не создана" : f.getName() + " " + f.getBody()));
        }
    }
}
