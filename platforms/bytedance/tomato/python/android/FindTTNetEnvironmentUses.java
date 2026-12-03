import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import java.io.BufferedInputStream;
import java.util.zip.ZipFile;

/** List direct uses of the environment accessors and stores to their backing field. */
public final class FindTTNetEnvironmentUses {
    private static final String OWNER = "Lcom/bytedance/ttnet/TTNetInit;";
    private static final String ENV = "Lcom/bytedance/ttnet/TTNetInit$ENV;";
    private static final String GET = OWNER + "->getEnv()" + ENV;
    private static final String SET = OWNER + "->setEnv(" + ENV + ")V";
    private static final String FIELD = OWNER + "->env:" + ENV;

    public static void main(String[] args) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("expected one APK path");
        int files = 0;
        try (ZipFile apk = new ZipFile(args[0])) {
            for (var entries = apk.entries(); entries.hasMoreElements();) {
                var entry = entries.nextElement();
                if (!entry.getName().matches("classes(?:[2-9]|[1-9][0-9]+)?\\.dex")) continue;
                files++;
                try (var input = new BufferedInputStream(apk.getInputStream(entry))) {
                    var dex = DexBackedDexFile.fromInputStream(null, input);
                    boolean hasMethod = dex.getMethodSection().stream().map(Object::toString)
                            .anyMatch(m -> m.equals(GET) || m.equals(SET));
                    boolean hasField = dex.getFieldSection().stream().map(Object::toString)
                            .anyMatch(FIELD::equals);
                    if (!hasMethod && !hasField) continue;
                    for (var cls : dex.getClasses()) {
                        for (var method : cls.getMethods()) {
                            var body = method.getImplementation();
                            if (body == null) continue;
                            for (var op : body.getInstructions()) {
                                if (!(op instanceof ReferenceInstruction ref)) continue;
                                String opcode = op.getOpcode().name;
                                if (!opcode.startsWith("invoke-") && !opcode.equals("sput-object")) continue;
                                String member = ref.getReference().toString();
                                if (member.equals(GET) || member.equals(SET) || member.equals(FIELD)) {
                                    System.out.println(entry.getName() + " " + method + " " + opcode + " " + member);
                                }
                            }
                        }
                    }
                }
            }
        }
        System.out.println("dex_files=" + files);
    }
}
