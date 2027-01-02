package com.zifang.z.security.forensics.core.spi;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

/** 本机命令执行器（取证侧只读取数）。 */
public final class LocalCommandRunner implements CommandRunner {

    private static final long TIMEOUT_SECONDS = 20L;

    @Override
    public String exec(String command) {
        Process process = null;
        try {
            process = new ProcessBuilder("sh", "-c", command).start();
            byte[] stdout = process.getInputStream().readAllBytes();
            if (!process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                return null;
            }
            int exit = process.exitValue();
            if (exit == 127 || exit == 126) {
                return null;
            }
            return new String(stdout, StandardCharsets.UTF_8);
        } catch (IOException e) {
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } finally {
            if (process != null) {
                process.destroy();
            }
        }
    }
}
