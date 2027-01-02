package com.zifang.z.security.telemetry.core.spi;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

/**
 * 本机命令执行器。
 *
 * <p>取不到事实就说取不到（返回 {@code null}）：采集层不猜、不补默认值，
 * 缺一条事实就少一条事实，检测层拿 UNKNOWN 处理比拿到假事实安全。
 */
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
            // 127/126 = 命令不存在或不可执行 ⇒ 事实取不到；其余退出码采信 stdout
            // （如 grep 无匹配退出 1，那本身就是事实）。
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
