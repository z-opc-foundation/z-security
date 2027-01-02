package com.zifang.z.security.forensics.web.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.forensics.core.domain.Evidence;
import com.zifang.z.security.forensics.core.domain.EvidenceManifest;
import com.zifang.z.security.forensics.core.domain.EvidenceType;
import com.zifang.z.security.forensics.core.domain.TimelineEntry;
import com.zifang.z.security.forensics.core.engine.EvidenceCollector;
import com.zifang.z.security.forensics.core.engine.ForensicsPackageWriter;
import com.zifang.z.security.forensics.core.engine.TimelineBuilder;
import com.zifang.z.security.forensics.core.spi.CommandRunner;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 终端取证管控面 —— 只读取证 + 时间线（全部真实调用 core 引擎）。
 *
 * <p>安全边界：本机真实操作只允许**只读**——
 * <ul>
 *   <li>证据采集的文件 / 目录路径必须落在 JVM 临时目录（{@code java.io.tmpdir}）之内；</li>
 *   <li>进程快照走 {@link ProcessHandle}（只读枚举），网络快照只跑只读 {@code lsof}；</li>
 *   <li>取证包只写入新建的临时目录，不动任何既有文件。</li>
 * </ul>
 *
 * @author zifang
 */
@RestController
@RequestMapping("/api/forensics")
public class ForensicsApiController {

    private final EvidenceCollector collector;
    private final ForensicsPackageWriter packageWriter;
    private final CommandRunner commandRunner;
    private final ObjectMapper mapper = new ObjectMapper();

    public ForensicsApiController(EvidenceCollector collector,
                                  ForensicsPackageWriter packageWriter,
                                  CommandRunner commandRunner) {
        this.collector = collector;
        this.packageWriter = packageWriter;
        this.commandRunner = commandRunner;
    }

    @GetMapping("/health")
    public Map<String, Object> health() {
        return Map.of("status", "UP", "module", "z-security-forensics");
    }

    /** 能力概览：证据类型枚举 + 命令执行器可用性 + 临时目录根（采集路径白名单）。 */
    @GetMapping("/overview")
    public Map<String, Object> overview() {
        List<Map<String, String>> types = Arrays.stream(EvidenceType.values())
                .map(type -> {
                    Map<String, String> item = new LinkedHashMap<>();
                    item.put("name", type.name());
                    item.put("label", type.label());
                    return item;
                })
                .toList();
        String probe = commandRunner.exec("echo forensics-probe");
        Map<String, Object> runner = new LinkedHashMap<>();
        runner.put("type", commandRunner.getClass().getSimpleName());
        runner.put("available", probe != null && !probe.isBlank());

        Map<String, Object> root = new LinkedHashMap<>();
        root.put("module", "z-security-forensics");
        root.put("readOnly", true);
        root.put("evidenceTypes", types);
        root.put("runner", runner);
        root.put("tempRoot", tempRoot().toString());
        root.put("packageLayout", List.of("manifest.json", "checksums.sha256", "evidence/"));
        root.put("collectScopes", List.of("TEMP_DIR_ONLY", "PROCESS_SNAPSHOT", "NETWORK_SNAPSHOT_READONLY"));
        return root;
    }

    /** 采集证据（路径限临时目录内）→ 清单 → 可选写取证包并自校验。 */
    @PostMapping("/collect")
    public ResponseEntity<Map<String, Object>> collect(@RequestBody(required = false) String body) throws IOException {
        JsonNode node = parseObject(body);
        String caseId = text(node, "caseId", "case-web");
        String deviceId = text(node, "deviceId", "localhost");
        boolean processSnapshot = !node.has("processSnapshot") || node.get("processSnapshot").asBoolean(true);
        boolean networkSnapshot = node.path("networkSnapshot").asBoolean(false);
        boolean writePackage = !node.has("writePackage") || node.get("writePackage").asBoolean(true);

        List<String> paths = new ArrayList<>();
        if (node.has("paths")) {
            JsonNode array = node.get("paths");
            if (!array.isArray()) {
                throw new IllegalArgumentException("paths 必须是字符串数组");
            }
            for (JsonNode item : array) {
                if (!item.isTextual() || item.asText().isBlank()) {
                    throw new IllegalArgumentException("paths 元素必须是非空字符串");
                }
                paths.add(item.asText());
            }
        }

        List<Evidence> evidences = new ArrayList<>();
        for (String raw : paths) {
            Path resolved = requireInsideTemp(raw);
            if (Files.isDirectory(resolved)) {
                evidences.add(collector.collectDirectory(deviceId, resolved.toString()));
            } else {
                evidences.add(collector.collectFile(deviceId, resolved.toString()));
            }
        }
        if (processSnapshot) {
            evidences.add(collector.collectProcessSnapshot(deviceId));
        }
        if (networkSnapshot) {
            evidences.add(collector.collectNetworkSnapshot(deviceId));
        }

        EvidenceManifest manifest = new EvidenceManifest(caseId, deviceId, Instant.now(), evidences);
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("caseId", manifest.caseId());
        root.put("deviceId", manifest.deviceId());
        root.put("createdAt", manifest.createdAt().toString());
        root.put("manifestSize", manifest.size());
        root.put("evidences", evidences.stream().map(this::toEvidenceMap).toList());

        if (writePackage) {
            // core 的取证包自校验只覆盖可复制、可重算的文件类证据（checksums.sha256 里只登记有副本的证据）；
            // 快照类证据仍留在清单响应里，但不进取证包（写进去会造出「校验必失败」的假包）。
            List<Evidence> packageEvidences = evidences.stream()
                    .filter(e -> e.type() == EvidenceType.FILE && e.verifiable())
                    .toList();
            List<String> excludedIds = evidences.stream()
                    .filter(e -> !packageEvidences.contains(e))
                    .map(Evidence::evidenceId)
                    .toList();
            EvidenceManifest packageManifest = new EvidenceManifest(caseId, deviceId, manifest.createdAt(), packageEvidences);
            Path directory = Files.createTempDirectory("z-security-forensics-" + safeName(caseId) + "-");
            List<Path> written = packageWriter.write(directory, packageManifest);
            ForensicsPackageWriter.VerificationReport report = packageWriter.verify(directory);
            Map<String, Object> pkg = new LinkedHashMap<>();
            pkg.put("directory", directory.toString());
            pkg.put("scope", "FILE_EVIDENCE_ONLY");
            pkg.put("includedEvidenceIds", packageEvidences.stream().map(Evidence::evidenceId).toList());
            pkg.put("excludedEvidenceIds", excludedIds);
            pkg.put("files", written.stream().map(Path::toString).toList());
            pkg.put("verification", Map.of("passed", report.passed(), "failures", report.failures()));
            root.put("package", pkg);
        }
        return ResponseEntity.ok(root);
    }

    /** 时间线构建：事件条目 + 证据（按时间升序合并）。 */
    @PostMapping("/timeline")
    public ResponseEntity<Map<String, Object>> timeline(@RequestBody(required = false) String body) {
        JsonNode node = parseObject(body);
        List<TimelineEntry> entries = new ArrayList<>();
        JsonNode entryArray = node.path("entries");
        if (!entryArray.isMissingNode() && !entryArray.isNull()) {
            if (!entryArray.isArray()) {
                throw new IllegalArgumentException("entries 必须是数组");
            }
            for (JsonNode item : entryArray) {
                if (!item.isObject()) {
                    throw new IllegalArgumentException("entries 元素必须是对象");
                }
                entries.add(new TimelineEntry(
                        parseInstant(requiredText(item, "timestamp"), "entries.timestamp"),
                        text(item, "category", "EVENT"),
                        text(item, "title", ""),
                        text(item, "detail", ""),
                        text(item, "source", "")));
            }
        }
        List<Evidence> evidences = new ArrayList<>();
        JsonNode evidenceArray = node.path("evidences");
        if (!evidenceArray.isMissingNode() && !evidenceArray.isNull()) {
            if (!evidenceArray.isArray()) {
                throw new IllegalArgumentException("evidences 必须是数组");
            }
            for (JsonNode item : evidenceArray) {
                if (!item.isObject()) {
                    throw new IllegalArgumentException("evidences 元素必须是对象");
                }
                evidences.add(parseEvidence(item));
            }
        }
        List<TimelineEntry> timeline = TimelineBuilder.build(entries, evidences);
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("count", timeline.size());
        root.put("timeline", timeline.stream().map(entry -> {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("timestamp", entry.timestamp().toString());
            item.put("category", entry.category());
            item.put("title", entry.title());
            item.put("detail", entry.detail());
            item.put("source", entry.source());
            return item;
        }).toList());
        return ResponseEntity.ok(root);
    }

    private Evidence parseEvidence(JsonNode item) {
        String evidenceId = requiredText(item, "evidenceId");
        String typeText = requiredText(item, "type");
        EvidenceType type;
        try {
            type = EvidenceType.valueOf(typeText.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("未知证据类型: " + typeText);
        }
        String name = requiredText(item, "name");
        String sha256 = item.hasNonNull("sha256") ? item.get("sha256").asText() : null;
        long sizeBytes = item.path("sizeBytes").asLong(0L);
        Instant collectedAt = item.hasNonNull("collectedAt")
                ? parseInstant(item.get("collectedAt").asText(), "evidences.collectedAt")
                : Instant.now();
        String deviceId = text(item, "deviceId", "unknown");
        Map<String, String> attributes = new LinkedHashMap<>();
        JsonNode attr = item.path("attributes");
        if (attr.isObject()) {
            Map<String, String> parsed = mapper.convertValue(attr, new com.fasterxml.jackson.core.type.TypeReference<Map<String, String>>() {
            });
            if (parsed != null) {
                attributes.putAll(parsed);
            }
        }
        return new Evidence(evidenceId, type, name, sha256, sizeBytes, collectedAt, deviceId, attributes);
    }

    private Map<String, Object> toEvidenceMap(Evidence evidence) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("evidenceId", evidence.evidenceId());
        item.put("type", evidence.type().name());
        item.put("typeLabel", evidence.type().label());
        item.put("name", evidence.name());
        item.put("sha256", evidence.sha256());
        item.put("sizeBytes", evidence.sizeBytes());
        item.put("verifiable", evidence.verifiable());
        item.put("collectedAt", evidence.collectedAt().toString());
        item.put("deviceId", evidence.deviceId());
        item.put("attributes", evidence.attributes());
        return item;
    }

    private JsonNode parseObject(String body) {
        if (body == null || body.isBlank()) {
            return mapper.createObjectNode();
        }
        JsonNode node;
        try {
            node = mapper.readTree(body);
        } catch (IOException e) {
            throw new IllegalArgumentException("请求体不是合法 JSON: " + e.getMessage());
        }
        if (node == null || !node.isObject()) {
            throw new IllegalArgumentException("请求体必须是 JSON 对象");
        }
        return node;
    }

    private static String requiredText(JsonNode node, String field) {
        JsonNode value = node.get(field);
        if (value == null || !value.isTextual() || value.asText().isBlank()) {
            throw new IllegalArgumentException("缺少字段 " + field);
        }
        return value.asText().trim();
    }

    private static String text(JsonNode node, String field, String fallback) {
        JsonNode value = node.get(field);
        if (value == null || value.isNull()) {
            return fallback;
        }
        String text = value.asText();
        return text == null || text.isBlank() ? fallback : text.trim();
    }

    private static Instant parseInstant(String text, String field) {
        try {
            return Instant.parse(text.trim());
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException(field + " 不是合法 ISO-8601 时间: " + text);
        }
    }

    /** JVM 临时目录真实路径（采集路径白名单根）。 */
    private static Path tempRoot() {
        Path root = Path.of(System.getProperty("java.io.tmpdir"));
        try {
            return root.toRealPath();
        } catch (IOException e) {
            return root.toAbsolutePath().normalize();
        }
    }

    /** 校验路径位于临时目录内并解析符号链接（只读取证：不碰临时目录之外的任何文件）。 */
    private static Path requireInsideTemp(String raw) {
        Path candidate = Path.of(raw.trim()).toAbsolutePath().normalize();
        try {
            if (Files.exists(candidate)) {
                candidate = candidate.toRealPath();
            } else {
                Path parent = candidate.getParent();
                if (parent != null && Files.exists(parent)) {
                    candidate = parent.toRealPath().resolve(candidate.getFileName());
                }
            }
        } catch (IOException e) {
            throw new IllegalArgumentException("无法解析路径: " + raw);
        }
        Path root = tempRoot();
        if (!candidate.startsWith(root)) {
            throw new IllegalArgumentException("路径必须位于临时目录内（" + root + "）: " + raw);
        }
        return candidate;
    }

    private static String safeName(String value) {
        String safe = value.replaceAll("[^A-Za-z0-9._-]", "_");
        return safe.isBlank() ? "case" : safe;
    }
}
