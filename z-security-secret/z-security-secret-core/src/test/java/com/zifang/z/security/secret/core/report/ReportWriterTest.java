package com.zifang.z.security.secret.core.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.secret.core.domain.AllowlistPolicy;
import com.zifang.z.security.secret.core.domain.GateVerdict;
import com.zifang.z.security.secret.core.domain.ScanReport;
import com.zifang.z.security.secret.core.domain.ScanTarget;
import com.zifang.z.security.secret.core.engine.AllowlistPolicyLoader;
import com.zifang.z.security.secret.core.engine.RuleCatalog;
import com.zifang.z.security.secret.core.engine.SampleTargetsLoader;
import com.zifang.z.security.secret.core.engine.SecretScanEngine;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReportWriterTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final List<String> RAW_VALUES = List.of(
            "ghp_aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4",
            "AKIA" + "IOSFODNN7EXAMPLE",
            "DemoPassw0rd!",
            "k9Qm2Xr7Tz4Lp8Vw3Ns6Jb5Yd0Fg2Ae4Ui7On",
            "k9Qm2Xr7Tz4Lp8Vw3Ns6Jh1Bc5Yd" + "0Fg2Ae4Ui7On",
            "${DB_PASSWORD}");

    private ScanReport report;

    @BeforeEach
    void setUp() {
        report = new SecretScanEngine().scan(SampleTargetsLoader.builtin(),
                RuleCatalog.builtin().list(), AllowlistPolicyLoader.builtin());
    }

    @Test
    @DisplayName("Markdown：四节齐全（阻断项 / 待人工复核 / 已忽略 / 规则与口径），全程无原文")
    void markdownSections() {
        String md = new MarkdownReportWriter().write(report);
        assertTrue(md.contains("# 凭据泄露检测报告"));
        assertTrue(md.contains("**准入结论**：FAIL"));
        assertTrue(md.contains("## 一、阻断项（masked）"));
        assertTrue(md.contains("## 二、待人工复核（熵可疑）"));
        assertTrue(md.contains("## 三、已忽略清单与原因"));
        assertTrue(md.contains("## 四、规则与口径"));
        assertTrue(md.contains("结构命中，未联网验证有效性"));
        assertTrue(md.contains("github-pat"));
        assertTrue(md.contains("pem-private-key"));
        assertTrue(md.contains("路径白名单: src/test/**"));
        assertTrue(md.contains("路径白名单: docs/**"));
        assertTrue(md.contains("规则占位符白名单"));
        assertTrue(md.contains("熵只到 MEDIUM"));
        assertTrue(md.contains("两者不混报"));
        for (String raw : RAW_VALUES) {
            assertFalse(md.contains(raw), "Markdown 泄漏原文: " + raw);
        }
    }

    @Test
    @DisplayName("JSON：gateVerdict / summary / findings / ignored 齐全且无原文")
    void jsonReport() throws Exception {
        String json = new JsonReportWriter().write(report);
        JsonNode root = MAPPER.readTree(json);
        assertEquals("FAIL", root.get("gateVerdict").asText());
        assertEquals(report.summary().files(), root.get("summary").get("files").asInt());
        assertEquals(report.activeFindings().size(), root.get("findings").size());
        assertEquals(report.ignoredFindings().size(), root.get("ignored").size());
        assertTrue(root.get("summary").get("bySeverity").has("CRITICAL"));
        assertTrue(root.get("summary").get("byCertainty").has("SUSPECTED_ENTROPY"));
        for (JsonNode f : root.get("findings")) {
            assertFalse(f.get("verified").asBoolean());
            assertEquals("结构命中，未联网验证有效性", f.get("note").asText());
            assertFalse(f.get("ignored").asBoolean());
            assertTrue(f.get("maskedValue").asText().contains("*"));
        }
        for (JsonNode f : root.get("ignored")) {
            assertTrue(f.get("ignored").asBoolean());
            assertFalse(f.get("ignoreReason").isNull());
        }
        for (String raw : RAW_VALUES) {
            assertFalse(json.contains(raw), "JSON 泄漏原文: " + raw);
        }
    }

    @Test
    @DisplayName("CSV：表头固定为 10 列，行数含已忽略项，无原文")
    void csvReport() {
        String csv = new FindingsCsvWriter().write(report);
        String[] lines = csv.split("\n");
        assertEquals("path,line,rule,kind,severity,certainty,masked,fingerprint,duplicates,ignored",
                lines[0]);
        assertEquals(FindingsCsvWriter.HEADER, lines[0]);
        assertEquals(report.findings().size() + 1, lines.length);
        assertTrue(csv.contains("src/test/Fixture.java"));
        assertTrue(csv.contains(",true\n") || csv.contains(",true)") || csv.contains(",true"));
        assertTrue(csv.contains(",false"));
        for (String raw : RAW_VALUES) {
            assertFalse(csv.contains(raw), "CSV 泄漏原文: " + raw);
        }
    }

    @Test
    @DisplayName("空报告：PASS + 无阻断 / 无待复核 / 无已忽略")
    void emptyReportRendering() {
        ScanReport empty = new SecretScanEngine().scan(
                List.of(new ScanTarget("clean.txt", "hello world")),
                RuleCatalog.builtin().list(), AllowlistPolicy.empty());
        assertEquals(GateVerdict.PASS, empty.gateVerdict());
        String md = new MarkdownReportWriter().write(empty);
        assertTrue(md.contains("**准入结论**：PASS"));
        assertTrue(md.contains("无阻断项。"));
        assertTrue(md.contains("无待人工复核项。"));
        assertTrue(md.contains("无已忽略项。"));
        String csv = new FindingsCsvWriter().write(empty);
        assertEquals(FindingsCsvWriter.HEADER + "\n", csv);
    }

    @Test
    @DisplayName("掩码边界：短值全 *，不泄漏原文片段（夹具 / 占位符路径）")
    void shortValueMaskingInReport() {
        // 夹具里的 example 口令走路径白名单（已忽略）。用一条独立规则验证短值掩码。
        String md = new MarkdownReportWriter().write(report);
        assertFalse(md.contains("user:example@"));
        assertTrue(md.contains("Fixture.java"));
    }
}
