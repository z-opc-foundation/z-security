package com.zifang.z.security.forensics.core.engine;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.zifang.z.security.forensics.core.domain.Evidence;
import com.zifang.z.security.forensics.core.domain.EvidenceManifest;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 取证包导出 —— 产出**可自校验**的取证目录。
 *
 * <p>目录结构：
 * <pre>
 *   case-001/
 *   ├── manifest.json        证据清单（谁在什么时候取了什么）
 *   ├── checksums.sha256     校验清单（sha256sum 兼容格式，可命令行核验）
 *   └── evidence/            证据副本（文件类证据）
 * </pre>
 *
 * <p>「取证包能被第三方独立核验」是它的核心价值：不依赖本仓也能验。
 */
public final class ForensicsPackageWriter {

    private final ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    /**
     * 导出取证包。
     *
     * @param directory 目标目录（不存在则创建）
     * @param manifest  证据清单
     * @return 实际写入的文件路径列表
     */
    public List<Path> write(Path directory, EvidenceManifest manifest) throws IOException {
        Files.createDirectories(directory);
        Path evidenceDir = directory.resolve("evidence");
        Files.createDirectories(evidenceDir);

        List<Path> written = new ArrayList<>();

        Path manifestPath = directory.resolve("manifest.json");
        Files.writeString(manifestPath, toJson(manifest), StandardCharsets.UTF_8);
        written.add(manifestPath);

        List<String> checksums = new ArrayList<>();
        for (Evidence evidence : manifest.evidences()) {
            if (!evidence.verifiable()) {
                continue;
            }
            if (evidence.type() == com.zifang.z.security.forensics.core.domain.EvidenceType.FILE) {
                Path source = Path.of(evidence.name());
                if (Files.isRegularFile(source)) {
                    Path copy = evidenceDir.resolve(safeName(evidence.evidenceId()));
                    Files.copy(source, copy, StandardCopyOption.REPLACE_EXISTING);
                    written.add(copy);
                    checksums.add(evidence.sha256() + "  evidence/" + copy.getFileName());
                    continue;
                }
            }
            checksums.add(evidence.sha256() + "  evidence/" + safeName(evidence.evidenceId()));
        }

        Path checksumPath = directory.resolve("checksums.sha256");
        Files.writeString(checksumPath, String.join("\n", checksums) + (checksums.isEmpty() ? "" : "\n"),
                StandardCharsets.UTF_8);
        written.add(checksumPath);
        return written;
    }

    /**
     * 校验取证包（按 checksums.sha256 重算比对）。
     *
     * @param directory 取证包目录
     * @return 校验报告（通过为 true，附失败明细）
     */
    public VerificationReport verify(Path directory) {
        Path checksumPath = directory.resolve("checksums.sha256");
        if (!Files.isRegularFile(checksumPath)) {
            return new VerificationReport(false, List.of("缺少 checksums.sha256"));
        }
        List<String> failures = new ArrayList<>();
        try {
            for (String line : Files.readAllLines(checksumPath, StandardCharsets.UTF_8)) {
                if (line.isBlank()) {
                    continue;
                }
                int separator = line.indexOf("  ");
                if (separator <= 0) {
                    failures.add("校验行格式非法: " + line);
                    continue;
                }
                String expected = line.substring(0, separator);
                String name = line.substring(separator + 2);
                Path target = directory.resolve(name);
                if (!Files.isRegularFile(target)) {
                    failures.add("证据文件缺失: " + name);
                    continue;
                }
                String actual;
                try {
                    actual = EvidenceCollector.sha256(target);
                } catch (java.security.NoSuchAlgorithmException e) {
                    failures.add("摘要算法不可用: " + e.getMessage());
                    continue;
                }
                if (!actual.equals(expected)) {
                    failures.add("摘要不符: " + name);
                }
            }
        } catch (IOException e) {
            failures.add("校验异常: " + e.getMessage());
        }
        return new VerificationReport(failures.isEmpty(), failures);
    }

    private String toJson(EvidenceManifest manifest) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("caseId", manifest.caseId());
        root.put("deviceId", manifest.deviceId());
        root.put("createdAt", manifest.createdAt().toString());
        root.put("evidenceCount", manifest.size());
        List<Map<String, Object>> items = new ArrayList<>();
        for (Evidence evidence : manifest.evidences()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("evidenceId", evidence.evidenceId());
            item.put("type", evidence.type().name());
            item.put("name", evidence.name());
            item.put("sha256", evidence.sha256());
            item.put("sizeBytes", evidence.sizeBytes());
            item.put("collectedAt", evidence.collectedAt().toString());
            item.put("attributes", evidence.attributes());
            items.add(item);
        }
        root.put("evidences", items);
        try {
            return mapper.writeValueAsString(root);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException("清单序列化失败", e);
        }
    }

    /** 文件名安全化（证据号里的 / : 等字符不能进路径）。 */
    static String safeName(String evidenceId) {
        return evidenceId.replaceAll("[^A-Za-z0-9._-]", "_");
    }

    /** 校验结果。 */
    public record VerificationReport(boolean passed, List<String> failures) {
    }
}
