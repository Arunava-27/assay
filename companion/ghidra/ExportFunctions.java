// Ghidra headless script for the Assay companion: writes every function's name, entry address and size as JSON to the path given.
// @category Assay
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import java.io.FileWriter;

public class ExportFunctions extends GhidraScript {
  @Override
  public void run() throws Exception {
    StringBuilder out = new StringBuilder("{\"functions\":[");
    boolean first = true;
    for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
      if (!first) out.append(',');
      first = false;
      out.append("{\"name\":\"").append(f.getName().replace("\\", "\\\\").replace("\"", "\\\"")).append("\",\"entry\":").append(f.getEntryPoint().getOffset())
         .append(",\"size\":").append(f.getBody().getNumAddresses()).append('}');
    }
    out.append("]}");
    try (FileWriter w = new FileWriter(getScriptArgs()[0])) { w.write(out.toString()); }
  }
}
