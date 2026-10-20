/* Полный листинг программы в текстовый файл: адрес, функция, байты, инструкция.
 * Зачем: прямые ссылки Ghidra не видят смещений в [rX+#off] и обращений через
 * базу в регистре; по полному листингу их можно искать текстом (grep), а
 * блоки, до которых анализ не дошёл, видны как разрывы.
 * Аргумент: путь выходного файла.
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.io.*;

public class DK2ListAll extends GhidraScript {
    @Override
    public void run() throws Exception {
        String out = getScriptArgs()[0];
        try (PrintWriter w = new PrintWriter(new BufferedWriter(new FileWriter(out)))) {
            InstructionIterator it = currentProgram.getListing().getInstructions(true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                Function f = getFunctionContaining(ins.getAddress());
                StringBuilder hb = new StringBuilder();
                for (byte b : ins.getBytes()) hb.append(String.format("%02x", b));
                w.printf("%s\t%s\t%s\t%s%n", ins.getAddress(),
                        f == null ? "-" : f.getName(), hb, ins);
            }
        }
    }
}
