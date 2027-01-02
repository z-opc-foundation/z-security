package com.zifang.z.security.supplychain.core.report;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.zifang.z.security.supplychain.core.domain.ArtifactVerification;
import com.zifang.z.security.supplychain.core.domain.LicenseFinding;
import com.zifang.z.security.supplychain.core.domain.SupplyChainReport;
import com.zifang.z.security.supplychain.core.domain.VulnerabilityFinding;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 供应链 JSON 报告 —— 机器读（入库 / 跨仓比对 / 趋势）。
 */
public final class JsonReportWriter {

    private final ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    /**
     * 渲染报告。
     *
     * @param report 供应链评估报告
     * @return JSON 文本
     */
    public String write(SupplyChainReport report) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("artifact", report.artifact().coordinate());
        root.put("decision", report.decision().name());
        root.put("blockingReasons", report.blockingReasons());
        root.put("reviewReasons", report.reviewReasons());

        ArtifactVerification v = report.verification();
        Map<String, Object> verification = new LinkedHashMap<>();
        verification.put("digestStatus", v.digestStatus().name());
        verification.put("signatureStatus", v.signatureStatus().name());
        verification.put("signerKeyId", v.signerKeyId());
        verification.put("notes", v.notes());
        root.put("verification", verification);

        List<Map<String, Object>> vulns = new ArrayList<>();
        for (VulnerabilityFinding f : report.vulnerabilities()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("vulnerabilityId", f.vulnerabilityId());
            item.put("component", f.component());
            item.put("severity", f.severity().name());
            item.put("cvssScore", f.cvssScore());
            item.put("confidence", f.confidence().name());
            item.put("fixedVersion", f.fixedVersion());
            item.put("fixAvailable", f.fixAvailable());
            item.put("directDependency", f.directDependency());
            item.put("depth", f.depth());
            vulns.add(item);
        }
        root.put("vulnerabilities", vulns);

        List<Map<String, Object>> licenses = new ArrayList<>();
        for (LicenseFinding f : report.licenseFindings()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("component", f.component());
            item.put("licenses", f.licenses());
            item.put("verdict", f.verdict().name());
            item.put("reason", f.reason());
            licenses.add(item);
        }
        root.put("licenseFindings", licenses);

        try {
            return mapper.writeValueAsString(root);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException("报告序列化失败", e);
        }
    }
}
