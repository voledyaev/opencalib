/* Принудительно дизассемблирует непокрытые участки кода 0xC00400-0xC6C000 (кроме таблицы 0xC04000-0xC04FFF), считает, сколько добавилось.
 * @category opencalib
 */
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
public class FillGaps extends GhidraScript {
  public void run() throws Exception {
    AddressSpace sp=currentProgram.getAddressFactory().getDefaultAddressSpace();
    Listing l=currentProgram.getListing();
    int before=0; for(Instruction i:l.getInstructions(true)) before++;
    long a=0xC00400L; int starts=0;
    while(a<0xC6C000L){
      if(a>=0xC04000L&&a<0xC05000L){a=0xC05000L;continue;}
      if(a>=0xC0F000L&&a<0xC10000L){a=0xC10000L;continue;}
      Address ad=sp.getAddress(a);
      if(l.getInstructionContaining(ad)==null && l.getDefinedDataContaining(ad)==null){
        byte b0=getByte(ad), b1=getByte(ad.add(1));
        if(!((b0==0&&b1==0)||(b0==-1&&b1==-1))){
          DisassembleCommand c=new DisassembleCommand(ad,null,true); c.applyTo(currentProgram,monitor); starts++;
        }
      }
      a+=2;
    }
    int after=0; for(Instruction i:l.getInstructions(true)) after++;
    println("инструкций было "+before+", стало "+after+", точек старта "+starts);
  }
}
