// Resolve instruction boundaries at overlapping 797 grid-cache address signatures.
// @category opencalib
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import java.util.*;
import java.nio.file.*;
import java.security.MessageDigest;

public class Trace797OffcutEntries extends GhidraScript {
    private PseudoDisassembler dis;
    private final Map<Long,PseudoInstruction> decoded = new HashMap<>();

    private PseudoInstruction instruction(long pc) {
        if (!decoded.containsKey(pc)) {
            PseudoInstruction hit = null;
            try { hit = dis.disassemble(toAddr(pc)); } catch (Exception e) { /* closed branch */ }
            decoded.put(pc,hit);
        }
        return decoded.get(pc);
    }

    private boolean actualBranch(long source, long entry, boolean call) {
        PseudoInstruction i = instruction(source);
        if (i == null || !(call ? i.getFlowType().isCall() : i.getFlowType().isJump())) return false;
        for (Address a : i.getFlows()) if (a.getOffset() == entry) return true;
        return false;
    }

    // On this exact C166 switch idiom CMPB bounds an unsigned byte before
    // indexing a ROM table of in-segment code offsets. Record only static edges.
    private List<Address> tableEdges(long pc) throws Exception {
        List<Address> out = new ArrayList<>();
        byte[] b = getBytes(toAddr(pc-16),18);
        int n = b[1] & 15;
        if ((b[0]&255)!=0x49 || (b[1]&0xf0)!=0x80 || n>7
            || (b[2]&255)!=0xea || (b[3]&255)!=0xe0 || (b[6]&255)!=0xc0 || (b[7]&255)!=0x84
            || (b[8]&255)!=0x5c || (b[9]&255)!=0x14 || b[10]!=6 || (b[11]&255)!=0xf4
            || (b[14]&255)!=0xa8 || (b[15]&255)!=0x44 || (b[16]&255)!=0x9c || b[17]!=4) return out;
        int base = (b[12]&255) | ((b[13]&255)<<8);
        int[] pages = {0x2e,0x2f,0x3c,3};
        int phys = (pages[base>>>14]<<14) + (base&0x3fff);
        if (phys < 0xb0000 || phys + 2*(n+1) > 0xc0000 || (base&0x3fff)+2*(n+1)>0x4000) return out;
        for (int idx=0;idx<=n;idx++) {
            byte[] slot = getBytes(toAddr(phys+2*idx),2);
            long target = (pc&0xff0000L) | (slot[0]&255) | ((slot[1]&255)<<8);
            out.add(toAddr(target));
        }
        return out;
    }

    private List<Long> trace(long entry, long target) throws Exception {
        Map<Long,Long> prev = new HashMap<>();
        ArrayDeque<Long> q = new ArrayDeque<>();
        q.add(entry); prev.put(entry, -1L);
        while (!q.isEmpty() && prev.size() < 12000) {
            long pc = q.removeFirst();
            PseudoInstruction i = instruction(pc);
            if (i == null) continue;
            if (pc==target) {
                List<Long> path = new ArrayList<>();
                for (long p=pc; p!=-1; p=prev.get(p)) path.add(p);
                Collections.reverse(path); return path;
            }
            List<Address> next = new ArrayList<>();
            if (i.getFallThrough()!=null) next.add(i.getFallThrough());
            if (i.getFlowType().isJump()) {
                next.addAll(Arrays.asList(i.getFlows()));
                if (i.getFlowType().isComputed()) next.addAll(tableEdges(pc));
            }
            for (Address a : next) {
                long n = a.getOffset();
                if (n < entry || n > target + 1024 || (n&1)!=0 || prev.containsKey(n)) continue;
                prev.put(n,pc); q.addLast(n);
            }
        }
        return null;
    }

    @Override public void run() throws Exception {
        dis = new PseudoDisassembler(currentProgram);
        for (String line : Files.readAllLines(Paths.get(getScriptArgs()[0]))) {
            String[] fields = line.split(" ");
            long at = Long.parseLong(fields[0]);
            PseudoInstruction whole = instruction(at-2), offcut = instruction(at);
            if (whole==null || whole.getLength()!=4 || offcut==null || (offcut.getLength()!=4 && offcut.getLength()!=2))
                throw new Exception("local boundary decode at "+Long.toHexString(at));
            String best = "none";
            for (int j=1;j<fields.length;j++) {
                String[] pair = fields[j].split(",");
                int kind = Integer.parseInt(pair[0]);
                long entry = Long.parseLong(pair[1]), source = Long.parseLong(pair[2]);
                if ((kind==1 || kind==4) && !actualBranch(source,entry,kind==1)) continue;
                List<Long> path = trace(entry,at-2);
                if (path==null) continue;
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                for (long pc : path) {
                    digest.update((byte)(pc>>16)); digest.update((byte)(pc>>8)); digest.update((byte)pc);
                    digest.update(instruction(pc).getBytes());
                }
                int tables = 0;
                for (long p:path) if (instruction(p).getFlowType().isJump()
                                       && instruction(p).getFlowType().isComputed()) tables++;
                int alternativeReachable = trace(entry,at) == null ? 0 : 1;
                best=kind+" "+entry+" "+source+" "+path.size()+" "+tables+" "+alternativeReachable+" "
                     +HexFormat.of().formatHex(digest.digest());
                break;
            }
            println("LOCAL_TRACE "+at+" "+whole.getMnemonicString()+" "+offcut.getMnemonicString()
                    +" "+best);
        }
    }
}
