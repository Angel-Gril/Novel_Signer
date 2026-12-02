import java.io.File;
import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

/** Run with app_process on Android 13. The argument is a writable parent directory. */
public final class ObserveUpdateFileEvents {
    private static boolean observed(Path log, String mask, Path file) throws IOException {
        String expected = mask + "\t" + file.getParent() + "\t" + file.getFileName();
        return Files.readAllLines(log, StandardCharsets.UTF_8).contains(expected);
    }

    private static void run(Path parent, String operation, Method md5Hex) throws Exception {
        Path dir = Files.createTempDirectory(parent, "update-event-");
        Path source = dir.resolve("update.apk.part");
        Path target = dir.resolve("update.apk");
        Path ready = dir.resolve("ready");
        Path done = dir.resolve("done");
        Path log = Files.createTempFile(Paths.get("/data/local/tmp"), "update-event-", ".txt");
        Process watcher = null;
        try {
            Files.write(source, new byte[]{1, 2, 3});
            // A regular file cannot replace a directory with renameTo.
            if (operation.equals("rename-failure")) Files.createDirectory(target);
            watcher = new ProcessBuilder("inotifyd", "-", dir + ":myndow")
                    .redirectOutput(log.toFile()).redirectErrorStream(true).start();

            for (int i = 0; i < 50 && !observed(log, "d", ready); i++) {
                Files.createFile(ready);
                Files.delete(ready);
                Thread.sleep(100);
            }
            if (!observed(log, "d", ready)) throw new IOException("watcher did not see start control");
            boolean result = operation.equals("delete")
                    ? source.toFile().delete() : source.toFile().renameTo(target.toFile());
            Files.createFile(done);
            Files.delete(done);
            for (int i = 0; i < 50 && !observed(log, "d", done); i++) Thread.sleep(100);
            if (!observed(log, "d", done)) throw new IOException("watcher did not see end control");

            System.out.println(operation + " result=" + result + " source_file=" + Files.isRegularFile(source)
                    + " target_file=" + Files.isRegularFile(target));
            if (md5Hex != null) {
                String digest = (String) md5Hex.invoke(null, target.toFile());
                boolean regular = target.toFile().isFile();
                String summary = digest == null ? "null" : digest.isEmpty() ? "empty" : digest;
                System.out.println(operation + " destination_md5=" + summary + " destination_is_file=" + regular);
                if (regular != operation.equals("rename-success")
                        || (regular && !"5289df737df57326fcdd22597afb1fac".equals(digest))) {
                    throw new IOException("unexpected destination control");
                }
            }
            List<String> lines = Files.readAllLines(log, StandardCharsets.UTF_8);
            for (String line : lines) {
                String[] parts = line.split("\t", -1);
                if (parts.length != 3 || !parts[1].equals(dir.toString()) || parts[0].contains("o"))
                    throw new IOException("incomplete or unexpected watcher output");
                if (parts[2].equals("update.apk.part") || parts[2].equals("update.apk"))
                    System.out.println(operation + " event=" + parts[0] + " name=" + parts[2]);
            }
            if (!watcher.isAlive() || result == operation.equals("rename-failure")
                    || Files.isRegularFile(source) != operation.equals("rename-failure")
                    || Files.isRegularFile(target) != operation.equals("rename-success"))
                throw new IOException("unexpected operation result or file state");
        } finally {
            if (watcher != null) {
                watcher.destroy();
                if (!watcher.waitFor(3, TimeUnit.SECONDS)) watcher.destroyForcibly().waitFor();
            }
            for (Path item : new Path[]{source, target, ready, done, dir, log}) Files.deleteIfExists(item);
        }
    }

    private static void checkDigestReadability(Path parent, Method md5Hex) throws Exception {
        Path fixture = Files.createTempFile(parent, "update-digest-", ".bin");
        try {
            Files.write(fixture, new byte[]{1, 2, 3});
            File file = fixture.toFile();
            for (String mode : new String[]{"rw-------", "---------", "rw-------"}) {
                Files.setPosixFilePermissions(fixture, PosixFilePermissions.fromString(mode));
                boolean readable = file.canRead();
                String digest = (String) md5Hex.invoke(null, file);
                boolean regular = file.isFile();
                System.out.println("mode=" + mode + " readable=" + readable + " md5=" + digest
                        + " is_file=" + regular);
                String expected = readable ? "5289df737df57326fcdd22597afb1fac" : null;
                if (readable != mode.startsWith("r") || !regular || !Objects.equals(expected, digest))
                    throw new IOException("unexpected file permission or digest result");
            }
        } finally {
            Files.deleteIfExists(fixture);
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1 || args.length > 2 || (args.length == 2
                && !(args[1].equals("--destination-digest") || args[1].equals("--digest-readability"))))
            throw new IllegalArgumentException("expected PARENT [--destination-digest | --digest-readability]");
        Path parent = Paths.get(args[0]).toAbsolutePath();
        Method md5Hex = args.length == 1 ? null : Class.forName("com.bytedance.common.utility.DigestUtils")
                .getMethod("md5Hex", File.class);
        if (args.length == 2 && args[1].equals("--digest-readability")) {
            checkDigestReadability(parent, md5Hex);
            return;
        }
        for (String op : new String[]{"rename-success", "rename-failure", "delete"}) run(parent, op, md5Hex);
    }
}
