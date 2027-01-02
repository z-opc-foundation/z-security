package com.zifang.z.security.forensics.core.engine;

import com.zifang.z.security.forensics.core.domain.Evidence;
import com.zifang.z.security.forensics.core.domain.EvidenceType;
import com.zifang.z.security.forensics.core.spi.CommandRunner;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 证据采集器 —— 把现场固定成可校验的证据。
 *
 * <p>取证的三条硬规矩：
 * <ol>
 *   <li><b>只读</b>：不改动被取证对象；</li>
 *   <li><b>带摘要</b>：每份证据都算 SHA-256，取证包可自校验、事后能证明「没被改过」；</li>
 *   <li><b>取不到就标注</b>：读不到的文件记 FAILED 而不是跳过——「本来该有的证据却取不到」本身就是要查的事。</li>
 * </ol>
 */
public final class EvidenceCollector {

    private final CommandRunner runner;

    public EvidenceCollector(CommandRunner runner) {
        this.runner = runner;
    }

    /**
     * 采集文件证据。
     *
     * @param deviceId 设备 id
     * @param path     文件路径
     * @return 证据；文件不可读时返回带失败说明的证据
     */
    public Evidence collectFile(String deviceId, String path) {
        Instant now = Instant.now();
        Path source = Path.of(path);
        Map<String, String> attributes = new LinkedHashMap<>();
        if (!Files.exists(source)) {
            attributes.put("status", "MISSING");
            return new Evidence(id("file", path), EvidenceType.FILE, path, null, 0L, now, deviceId, attributes);
        }
        try {
            attributes.put("size", String.valueOf(Files.size(source)));
            attributes.put("modifiedAt", String.valueOf(Files.getLastModifiedTime(source).toMillis()));
            String mode = posixMode(source);
            if (mode != null) {
                attributes.put("mode", mode);
            }
            return new Evidence(id("file", path), EvidenceType.FILE, path, sha256(source), Files.size(source), now, deviceId, attributes);
        } catch (IOException | NoSuchAlgorithmException e) {
            attributes.put("status", "FAILED");
            attributes.put("error", e.getMessage());
            return new Evidence(id("file", path), EvidenceType.FILE, path, null, 0L, now, deviceId, attributes);
        }
    }

    /**
     * 采集目录证据（目录清单摘要，不拷贝内容）。
     *
     * @param deviceId 设备 id
     * @param path     目录路径
     * @return 证据
     */
    public Evidence collectDirectory(String deviceId, String path) {
        Instant now = Instant.now();
        Path source = Path.of(path);
        Map<String, String> attributes = new LinkedHashMap<>();
        if (!Files.isDirectory(source)) {
            attributes.put("status", "MISSING");
            return new Evidence(id("dir", path), EvidenceType.DIRECTORY, path, null, 0L, now, deviceId, attributes);
        }
        try (java.util.stream.Stream<Path> children = Files.list(source)) {
            List<String> entries = children.map(child -> child.getFileName().toString()).sorted().toList();
            attributes.put("entryCount", String.valueOf(entries.size()));
            String digest = digest(entries.toString());
            return new Evidence(id("dir", path), EvidenceType.DIRECTORY, path, digest, 0L, now, deviceId, attributes);
        } catch (IOException | NoSuchAlgorithmException e) {
            attributes.put("status", "FAILED");
            attributes.put("error", e.getMessage());
            return new Evidence(id("dir", path), EvidenceType.DIRECTORY, path, null, 0L, now, deviceId, attributes);
        }
    }

    /**
     * 采集进程快照证据。
     *
     * @param deviceId 设备 id
     * @return 证据
     */
    public Evidence collectProcessSnapshot(String deviceId) {
        Instant now = Instant.now();
        Map<String, String> attributes = new LinkedHashMap<>();
        List<String> lines = new ArrayList<>();
        ProcessHandle.allProcesses().forEach(handle -> {
            // ProcessHandle.info() 直接返回 Info（不是 Optional）；commandLine 优先，退回 command。
            String command = handle.info().commandLine().orElse(handle.info().command().orElse("?"));
            lines.add(handle.pid() + " " + command);
        });
        lines.sort(Comparator.comparing(String::trim));
        attributes.put("processCount", String.valueOf(lines.size()));
        try {
            return new Evidence(id("proc", "snapshot"), EvidenceType.PROCESS, "process-snapshot",
                    digest(String.join("\n", lines)), 0L, now, deviceId, attributes);
        } catch (NoSuchAlgorithmException e) {
            attributes.put("status", "FAILED");
            return new Evidence(id("proc", "snapshot"), EvidenceType.PROCESS, "process-snapshot", null, 0L, now, deviceId, attributes);
        }
    }

    /**
     * 采集网络快照证据（监听端口）。
     *
     * @param deviceId 设备 id
     * @return 证据
     */
    public Evidence collectNetworkSnapshot(String deviceId) {
        Instant now = Instant.now();
        Map<String, String> attributes = new LinkedHashMap<>();
        String output = runner.exec("lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null");
        if (output == null) {
            attributes.put("status", "UNAVAILABLE");
            return new Evidence(id("net", "snapshot"), EvidenceType.NETWORK, "network-snapshot", null, 0L, now, deviceId, attributes);
        }
        try {
            attributes.put("lineCount", String.valueOf(output.lines().count()));
            return new Evidence(id("net", "snapshot"), EvidenceType.NETWORK, "network-snapshot",
                    digest(output), 0L, now, deviceId, attributes);
        } catch (NoSuchAlgorithmException e) {
            attributes.put("status", "FAILED");
            return new Evidence(id("net", "snapshot"), EvidenceType.NETWORK, "network-snapshot", null, 0L, now, deviceId, attributes);
        }
    }

    static String id(String prefix, String name) {
        return prefix + ":" + name;
    }

    static String sha256(Path path) throws IOException, NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream in = Files.newInputStream(path)) {
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) > 0) {
                digest.update(buffer, 0, read);
            }
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    static String digest(String text) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return HexFormat.of().formatHex(digest.digest(text.getBytes(StandardCharsets.UTF_8)));
    }

    static String posixMode(Path path) {
        try {
            Set<PosixFilePermission> permissions = Files.getPosixFilePermissions(path);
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
}
