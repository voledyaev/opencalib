/* Ensure that a reused Ghidra program contains the requested input image.
 * Args: expected byte length, SHA-256. Run before synthetic probe blocks.
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import java.security.MessageDigest;

public class VerifyImage extends GhidraScript {
    @Override
    public void run() throws Exception {
        if (!currentProgram.getLanguageID().toString().equals("C166:LE:16:default"))
            throw new Exception("unexpected processor language");
        int length = Integer.decode(getScriptArgs()[0]);
        byte[] data = getBytes(toAddr(0), length);
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder hex = new StringBuilder();
        for (byte b : digest) hex.append(String.format("%02x", b & 255));
        if (!hex.toString().equalsIgnoreCase(getScriptArgs()[1]))
            throw new Exception("Ghidra memory differs from the requested input image");
        println("IMAGE " + length + " " + hex + " PASS");
    }
}
