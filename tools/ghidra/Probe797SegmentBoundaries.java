// Bound start/operand classification to known calibration roots and separately measured local entry candidates.
// @category opencalib
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import java.nio.file.*;
import java.util.*;

public class Probe797SegmentBoundaries extends GhidraScript {
    private final Map<Long,PseudoInstruction> decoded=new HashMap<>();
    private PseudoDisassembler decoder;
    private PseudoInstruction ins(long pc) {
        if(!decoded.containsKey(pc)) {
            try {decoded.put(pc,decoder.disassemble(toAddr(pc)));}
            catch(Exception e){decoded.put(pc,null);}
        }
        return decoded.get(pc);
    }
    @Override public void run() throws Exception {
        decoder=new PseudoDisassembler(currentProgram);
        List<String> lines=Files.readAllLines(Path.of(getScriptArgs()[0]));
        Map<Long,List<Long>> extra=new HashMap<>();
        List<Long> trusted=new ArrayList<>(), candidate=new ArrayList<>(), vector=new ArrayList<>(), raw=new ArrayList<>();
        for(String line:lines) {
            String[] p=line.split(" ");
            long at=Long.parseLong(p[1]);
            if(p[0].equals("A")) trusted.add(at);
            if(p[0].equals("B")){
                long source=Long.parseLong(p[2]);
                PseudoInstruction i=ins(source);
                if(i!=null && i.getFlowType().isCall())
                    for(Address dest:i.getFlows()) if(dest.getOffset()==at) candidate.add(at);
            }
            if(p[0].equals("V")) vector.add(at);
            if(p[0].equals("R")) raw.add(at);
            if(p[0].equals("E")){
                ArrayList<Long> targets=new ArrayList<>();
                for(int j=2;j<p.length;j++)targets.add(Long.parseLong(p[j]));
                extra.put(at,targets);
            }
        }
        long base=raw.get(0)&~65535L;
        for(int tier=0;tier<3;tier++){
            TreeMap<Long,Long> origin=new TreeMap<>();
            ArrayDeque<Long> q=new ArrayDeque<>();
            List<Long> roots=tier==0?trusted:(tier==1?candidate:vector);
            for(long r:roots){origin.put(r,r);q.add(r);}
            while(!q.isEmpty()){
                long pc=q.remove();
                PseudoInstruction i=ins(pc);
                if(i==null)continue;
                ArrayList<Long> edges=new ArrayList<>();
                if(i.getFallThrough()!=null)edges.add(i.getFallThrough().getOffset());
                if(i.getFlowType().isCall() || i.getFlowType().isJump())
                    for(Address dest:i.getFlows()) edges.add(dest.getOffset());
                if(i.getFlowType().isComputed())edges.addAll(extra.getOrDefault(pc,List.of()));
                for(long t:edges){
                    if(t<base || t>=base+65536 || (t&1)!=0 || origin.containsKey(t))continue;
                    origin.put(t,origin.get(pc));q.add(t);
                }
            }
            for(long at:raw){
                boolean start=origin.containsKey(at) && ins(at)!=null;
                boolean second=origin.containsKey(at-2) && ins(at-2)!=null && ins(at-2).getLength()==4;
                String mnemonic=start ? ins(at).getMnemonicString().toLowerCase() : "-";
                println("SEG_POINT "+tier+" "+at+" "+(start?origin.get(at):-1)+" "+(second?origin.get(at-2):-1)+" "+mnemonic);
            }
            println("SEG_ROOTS "+tier+" "+new HashSet<>(roots).size()+" "+origin.size());
        }
    }
}
