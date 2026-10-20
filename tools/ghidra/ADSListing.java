/* Полный листинг программы в текстовый файл: адрес, байты, инструкция,
 * функция-владелец. Нужен потому, что поиск потребителей калибровок идёт
 * по тексту операндов ([rX+#off], extp-контекст), а getScalar() смещения
 * в косвенных операндах не возвращает (REVERSE.md, «Ловушки»). Один раз
 * снятый листинг позволяет искать по тексту и по байтам без перезапуска
 * Ghidra.
 * Аргумент: путь к выходному файлу.
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.io.*;

public class ADSListing extends GhidraScript {
    @Override
    public void run() throws Exception {
        String out = getScriptArgs()[0];
        try (PrintWriter w = new PrintWriter(new FileWriter(out))) {
            InstructionIterator it = currentProgram.getListing().getInstructions(true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                Function f = getFunctionContaining(ins.getAddress());
                StringBuilder hb = new StringBuilder();
                for (byte b : ins.getBytes()) hb.append(String.format("%02x", b & 0xff));
                w.printf("%s\t%s\t%s\t%s%n", ins.getAddress(), hb, ins,
                        f == null ? "-" : f.getName());
            }
        }
    }
}
