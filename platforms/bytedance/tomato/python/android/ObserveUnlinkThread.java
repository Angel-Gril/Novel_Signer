import android.os.Process;
import android.system.Os;
import android.system.StructStat;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.concurrent.FutureTask;

/** Delete only newly created control files and emit a receipt from each deleting thread. */
public final class ObserveUnlinkThread {
    public static void main(String[] args) throws Exception {
        if (args.length != 2 || !args[1].matches("[a-z0-9]{8}"))
            throw new IllegalArgumentException("expected control directory and eight-character test ID");
        Path parent = Paths.get(args[0]).toRealPath();
        for (int i = 0; i < 3; i++) {
            String name = "ud" + args[1] + i;
            Path file = Files.createTempFile(parent, "unlink-control-", ".tmp");
            try {
                FutureTask<String> op = new FutureTask<>(() -> {
                    int tid = Process.myTid();
                    String comm = new String(Files.readAllBytes(Paths.get("/proc/self/task/" + tid + "/comm")),
                            StandardCharsets.US_ASCII).trim();
                    if (!name.equals(comm)) throw new IllegalStateException("kernel thread name mismatch");
                    StructStat stat = Os.stat(file.toString());
                    if (!file.toFile().delete()) throw new IllegalStateException("File.delete returned false");
                    if (!Files.notExists(file)) throw new IllegalStateException("file still present or inaccessible");
                    return name + " " + Process.myPid() + " " + tid + " " + stat.st_dev + " " + stat.st_ino;
                });
                Thread thread = new Thread(op, name);
                thread.start();
                String receipt = op.get();
                thread.join();
                System.out.println(receipt);
            } finally {
                Files.deleteIfExists(file);
            }
        }
    }
}
