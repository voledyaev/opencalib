/* Полный листинг разобранного кода в текстовый файл: адрес, функция,
 * инструкция. Нужен затем, чтобы искать потребителей битов-флагов
 * (0xfd4c.0x1 и т. п.) и переменных RAM обычным grep, а не новым запуском
 * Ghidra на каждый вопрос: битовые операнды Ghidra ссылками не оформляет.
 * Аргумент: путь выходного файла.
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.io.*;

public class DK1Listing extends GhidraScript {
    public void run() throws Exception {
        PrintWriter w = new PrintWriter(new FileWriter(getScriptArgs()[0]));
        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            Function f = getFunctionContaining(ins.getAddress());
            w.printf("%s %s %s%n", ins.getAddress(), f == null ? "?" : f.getName(), ins.toString().toLowerCase());
        }
        w.close();
    }
}
