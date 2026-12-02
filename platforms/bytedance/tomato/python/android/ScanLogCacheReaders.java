import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.reference.StringReference;
import java.io.BufferedInputStream;
import java.io.InputStream;
import java.util.List;
import java.util.zip.ZipFile;

/** Report direct invokes and exact string loads of the reader log-cache getter. */
public class ScanLogCacheReaders {
    private static final String OWNER = "Lcom/dragon/read/base/util/LogWrapper;";
    private static final String NAME = "getCachedLogRecordByBiz";
    private static final String CONSUME = "consumeCacheRecords";

    private static boolean getter(MethodReference method) {
        return method.getDefiningClass().equals(OWNER) && method.getName().equals(NAME)
                && method.getParameterTypes().equals(List.of("Ljava/lang/String;"))
                && method.getReturnType().equals("Ljava/util/List;");
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("Expected APK path");
        int files = 0, definitions = 0, invokes = 0, literals = 0;
        try (ZipFile apk = new ZipFile(args[0])) {
            var entries = apk.entries();
            while (entries.hasMoreElements()) {
                var entry = entries.nextElement();
                if (!entry.getName().matches("classes(?:[2-9]|[1-9][0-9]+)?\\.dex")) continue;
                files++;
                try (InputStream in = new BufferedInputStream(apk.getInputStream(entry))) {
                    var dex = DexBackedDexFile.fromInputStream(null, in);
                    // Both a method ID and a const-string operand require a string table entry.
                    if (dex.getStringReferences().stream().map(s -> s.getString())
                            .noneMatch(s -> s.equals(NAME) || s.equals(CONSUME))) continue;
                    for (var cls : dex.getClasses()) {
                        for (Method method : cls.getMethods()) {
                            if (getter(method)) {
                                definitions++;
                                System.out.printf("definition %s %s%n", entry.getName(), method);
                            }
                            var body = method.getImplementation();
                            if (body == null) continue;
                            if (method.getName().equals(CONSUME) && method.getReturnType().equals("V")
                                    && method.getParameterTypes().equals(List.of(
                                            "Lcom/dragon/read/base/depend/j;", "Ljava/util/List;"))) {
                                System.out.printf("consumer_body %s %s%n", entry.getName(), method);
                            }
                            int offset = 0;
                            for (var insn : body.getInstructions()) {
                                if (insn instanceof ReferenceInstruction ri) {
                                    var ref = ri.getReference();
                                    String op = insn.getOpcode().name;
                                    if (op.startsWith("invoke-") && ref instanceof MethodReference m && getter(m)) {
                                        invokes++;
                                        System.out.printf("invoke %s %s +%x%n", entry.getName(), method, offset);
                                    } else if (op.startsWith("const-string") && ref instanceof StringReference s
                                            && s.getString().equals(NAME)) {
                                        literals++;
                                        System.out.printf("literal %s %s +%x%n", entry.getName(), method, offset);
                                    }
                                }
                                offset += insn.getCodeUnits();
                            }
                        }
                    }
                }
            }
        }
        if (files == 0) throw new IllegalArgumentException("No root classes DEX entries");
        System.out.printf("dex=%d definitions=%d invokes=%d literals=%d%n", files, definitions, invokes, literals);
    }
}
