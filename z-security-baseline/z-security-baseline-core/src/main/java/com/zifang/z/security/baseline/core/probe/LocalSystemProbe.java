package com.zifang.z.security.baseline.core.probe;

import com.zifang.z.security.baseline.core.domain.OsFamily;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * 本机探针 —— 真机实现。
 *
 * <p>三条硬规矩：
 * <ol>
 *   <li>**只读**：不写文件、不改配置、不杀进程；处置动作归 z-security-response。</li>
 *   <li>**命令白名单**：只执行本仓规则库里写死的只读命令，不接受外部拼接。</li>
 *   <li>**取不到事实就说取不到**：命令缺失/超时/无权限一律返回 {@code null}（判不了），
 *       交由引擎判 UNKNOWN——不把「查不到」粉饰成「合规」。</li>
 * </ol>
 */
public final class LocalSystemProbe implements SystemProbe {

    private static final long COMMAND_TIMEOUT_SECONDS = 15L;

    @Override
    public OsFamily currentOs() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) {
            return OsFamily.WINDOWS;
        }
        if (os.contains("mac") || os.contains("darwin")) {
            return OsFamily.MACOS;
        }
        return OsFamily.LINUX;
    }

    @Override
    public String exec(String command) {
        Process process = null;
        try {
            process = new ProcessBuilder("sh", "-c", command).start();
            byte[] stdout = process.getInputStream().readAllBytes();
            if (!process.waitFor(COMMAND_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                return null;
            }
            // 127/126 = 命令不存在或不可执行 ⇒ 事实取不到；其余退出码一律采信 stdout（grep 无匹配退出 1 也是事实）。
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

    @Override
    public boolean pathExists(String path) {
        return path != null && Files.exists(Path.of(path));
    }

    @Override
    public String readFile(String path) {
        if (path == null) {
            return null;
        }
        try {
            return Files.readString(Path.of(path), StandardCharsets.UTF_8);
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    @Override
    public String fileMode(String path) {
        if (path == null) {
            return null;
        }
        try {
            Set<PosixFilePermission> permissions = Files.getPosixFilePermissions(Path.of(path));
            boolean[] bits = new boolean[9];
            for (PosixFilePermission permission : permissions) {
                switch (permission) {
                    case OWNER_READ -> bits[0] = true;
                    case OWNER_WRITE -> bits[1] = true;
                    case OWNER_EXECUTE -> bits[2] = true;
                    case GROUP_READ -> bits[3] = true;
                    case GROUP_WRITE -> bits[4] = true;
                    case GROUP_EXECUTE -> bits[5] = true;
                    case OTHERS_READ -> bits[6] = true;
                    case OTHERS_WRITE -> bits[7] = true;
                    case OTHERS_EXECUTE -> bits[8] = true;
                    default -> {
                    }
                }
            }
            StringBuilder octal = new StringBuilder(9);
            for (int group = 0; group < 3; group++) {
                int value = (bits[group * 3] ? 4 : 0) + (bits[group * 3 + 1] ? 2 : 0) + (bits[group * 3 + 2] ? 1 : 0);
                octal.append(value);
            }
            return octal.toString();
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    @Override
    public Boolean processRunning(String name) {
        if (name == null || name.isBlank()) {
            return null;
        }
        String output = exec("ps -A -o comm= 2>/dev/null");
        if (output == null) {
            return null;
        }
        for (String line : output.split("\\R")) {
            String comm = line.trim();
            if (comm.equalsIgnoreCase(name) || comm.endsWith("/" + name)) {
                return Boolean.TRUE;
            }
        }
        return Boolean.FALSE;
    }

    @Override
    public Set<String> listeningPorts() {
        String output = exec("lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null");
        if (output == null) {
            return null;
        }
        Set<String> ports = new HashSet<>();
        for (String line : output.split("\\R")) {
            int index = line.lastIndexOf(':');
            if (index < 0 || index == line.length() - 1) {
                continue;
            }
            String port = line.substring(index + 1).trim();
            if (!port.isEmpty() && port.chars().allMatch(Character::isDigit)) {
                ports.add(port);
            }
        }
        return ports;
    }
}
