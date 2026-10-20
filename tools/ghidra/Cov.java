/* Покрытие: байты в инструкциях по секторам 4К, плюс проверка, лежат ли смещения из аргументов внутри инструкций.
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
public class Cov extends GhidraScript {
  public void run() throws Exception {
    AddressSpace sp=currentProgram.getAddressFactory().getDefaultAddressSpace();
    Listing l=currentProgram.getListing();
    byte[] img=new byte[0x80000];
    currentProgram.getMemory().getBytes(sp.getAddress(0xC00000L),img);
    long tot=0,cov=0,nz=0;
    StringBuilder sb=new StringBuilder();
    for(int s=0;s<0x80000;s+=0x1000){
      int c=0,z=0;
      for(int i=s;i<s+0x1000;i++){
        if(img[i]!=0 && img[i]!=(byte)0xff) z++;
        if(l.getInstructionContaining(sp.getAddress(0xC00000L+i))!=null) c++;
      }
      tot+=0x1000;cov+=c;nz+=z;
      sb.append(String.format("%05X:%3d/%3d ",s,c*100/0x1000,z*100/0x1000));
      if((s/0x1000)%6==5) {println(sb.toString());sb=new StringBuilder();}
    }
    println(sb.toString());
    println(String.format("ИТОГО: в инструкциях %d из %d ненулевых байт (%.1f%%), функций %d",cov,nz,100.0*cov/nz,currentProgram.getFunctionManager().getFunctionCount()));
    for(String a:getScriptArgs()){ long v=Long.decode(a); Instruction in=l.getInstructionContaining(sp.getAddress(v));
      println(String.format("%s: %s",a, in==null?"НЕ ДИЗАССЕМБЛИРОВАНО":(in.getAddress()+" "+in)));}
  }
}
