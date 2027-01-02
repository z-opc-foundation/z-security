package com.zifang.z.security.supplychain.web.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.supplychain.core.domain.AdmissionPolicy;
import com.zifang.z.security.supplychain.core.domain.Artifact;
import com.zifang.z.security.supplychain.core.domain.LicensePolicy;
import com.zifang.z.security.supplychain.core.domain.Sbom;
import com.zifang.z.security.supplychain.core.domain.SupplyChainReport;
import com.zifang.z.security.supplychain.core.engine.SbomParser;
import com.zifang.z.security.supplychain.core.engine.SupplyChainEngine;
import com.zifang.z.security.supplychain.core.engine.VulnerabilityDb;
import com.zifang.z.security.supplychain.core.report.MarkdownReportWriter;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 软件供应链准入管控面 REST 端点。
 *
 * <p>只读推演：样例 SBOM / 漏洞库 / 许可证策略来自内置资源，评估走
 * {@link SupplyChainEngine}（纯内存计算，不写盘、不联网）。
 *
 * @author zifang
 */
@RestController
@RequestMapping("/api/supplychain")
public class SupplychainApiController {

    /** 内置样例 SBOM 资源路径（与 core 样例一致）。 */
    static final String SAMPLE_SBOM_RESOURCE = "supplychain/samples/sbom-sample.json";

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final SupplyChainEngine engine;
    private final VulnerabilityDb vulnerabilityDb;
    private final LicensePolicy licensePolicy;
    private final AdmissionPolicy admissionPolicy;
    private final MarkdownReportWriter markdownReportWriter;

    public SupplychainApiController(SupplyChainEngine engine,
                                    VulnerabilityDb vulnerabilityDb,
                                    LicensePolicy licensePolicy,
                                    AdmissionPolicy admissionPolicy,
                                    MarkdownReportWriter markdownReportWriter) {
        this.engine = engine;
        this.vulnerabilityDb = vulnerabilityDb;
        this.licensePolicy = licensePolicy;
        this.admissionPolicy = admissionPolicy;
        this.markdownReportWriter = markdownReportWriter;
    }

    /** 健康检查。 */
    @GetMapping("/health")
    public Map<String, Object> health() {
        return Map.of("status", "UP", "module", "z-security-supplychain");
    }

    /** 内置样例概览：样例 SBOM + 漏洞库 + 许可证策略 + 准入策略。 */
    @GetMapping("/sample")
    public Map<String, Object> sample() {
        JsonNode sbom = readSampleSbom();

        Map<String, Object> policy = new LinkedHashMap<>();
        policy.put("allowed", licensePolicy.allowed());
        policy.put("denied", licensePolicy.denied());
        policy.put("unknownVerdict", licensePolicy.unknownVerdict());

        Map<String, Object> admission = new LinkedHashMap<>();
        admission.put("maxBlockingCvss", admissionPolicy.maxBlockingCvss());
        admission.put("rejectOnDeniedLicense", admissionPolicy.rejectOnDeniedLicense());
        admission.put("rejectOnUnknownLicense", admissionPolicy.rejectOnUnknownLicense());
        admission.put("requireSignature", admissionPolicy.requireSignature());
        admission.put("requireCompleteSbom", admissionPolicy.requireCompleteSbom());
        admission.put("rejectOnUndeterminedMatch", admissionPolicy.rejectOnUndeterminedMatch());

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("components", sbom.path("components").size());
        summary.put("vulnerabilities", vulnerabilityDb.size());
        summary.put("allowedLicenses", licensePolicy.allowed().size());
        summary.put("deniedLicenses", licensePolicy.denied().size());

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sbom", sbom);
        out.put("vulnerabilities", vulnerabilityDb.list());
        out.put("licensePolicy", policy);
        out.put("admissionPolicy", admission);
        out.put("summary", summary);
        return out;
    }

    /**
     * 对请求体里的 CycloneDX SBOM JSON 跑准入闸。
     *
     * <p>返回 decision / 阻断与待复核理由 / 漏洞发现 / 许可证判定 / 制品核验 / Markdown 报告。
     * 请求体不是合法 SBOM（非法 JSON、缺 name/version 等）⇒ 400 + 错误信息。
     */
    @PostMapping("/evaluate")
    public ResponseEntity<Map<String, Object>> evaluate(@RequestBody(required = false) String body) {
        if (body == null || body.isBlank()) {
            return badRequest("请求体不能为空：需要 CycloneDX SBOM JSON");
        }
        Sbom sbom;
        try {
            sbom = SbomParser.parse(body);
        } catch (IllegalArgumentException e) {
            return badRequest(e.getMessage() == null ? "SBOM 不合法" : e.getMessage());
        } catch (UncheckedIOException e) {
            Throwable cause = e.getCause();
            String detail = cause == null || cause.getMessage() == null ? e.getMessage() : cause.getMessage();
            return badRequest("SBOM JSON 解析失败: " + detail);
        }

        // 未提供制品内容 / 摘要 / 公钥：只做 SBOM 侧的漏洞、许可证、完整性判定，
        // 制品核验会如实报 UNSIGNED / UNVERIFIABLE（不假装验过）。
        Artifact artifact = new Artifact(sbom.subject(), "sbom", "SHA-256",
                null, null, null, null, null, "supplychain-web");

        SupplyChainReport report = engine.evaluate(artifact, null, sbom, null, null);

        Map<String, Object> sbomSummary = new LinkedHashMap<>();
        sbomSummary.put("id", sbom.id());
        sbomSummary.put("subject", sbom.subject());
        sbomSummary.put("tool", sbom.tool());
        sbomSummary.put("generatedAt", sbom.generatedAt());
        sbomSummary.put("completeness", sbom.completeness());
        sbomSummary.put("components", sbom.size());
        sbomSummary.put("directDependencies", sbom.directDependencies().size());
        sbomSummary.put("transitiveDependencies", sbom.transitiveDependencies().size());

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("decision", report.decision());
        out.put("decisionLabel", report.decision().label());
        out.put("admitted", report.decision().admitted());
        out.put("blockingReasons", report.blockingReasons());
        out.put("reviewReasons", report.reviewReasons());
        out.put("reasons", report.reasons());
        out.put("vulnerabilities", report.vulnerabilities());
        out.put("actionableCount", report.actionableVulnerabilities().size());
        out.put("licenseFindings", report.licenseFindings());
        out.put("verification", report.verification());
        out.put("artifact", report.artifact());
        out.put("sbom", sbomSummary);
        out.put("markdown", markdownReportWriter.write(report));
        return ResponseEntity.ok(out);
    }

    private static JsonNode readSampleSbom() {
        try (InputStream in = SupplychainApiController.class.getClassLoader()
                .getResourceAsStream(SAMPLE_SBOM_RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("内置样例 SBOM 缺失: " + SAMPLE_SBOM_RESOURCE);
            }
            return MAPPER.readTree(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new UncheckedIOException("读取内置样例 SBOM 失败", e);
        }
    }

    private static ResponseEntity<Map<String, Object>> badRequest(String message) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("error", message);
        out.put("module", "z-security-supplychain");
        return ResponseEntity.badRequest().body(out);
    }
}
