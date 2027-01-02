package com.zifang.z.security.network.core.report;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.network.core.domain.AuditFinding;
import com.zifang.z.security.network.core.domain.ExposureEntry;
import com.zifang.z.security.network.core.domain.NetworkAuditReport;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** JSON 报告。 */
public class JsonReportWriter {

    private final ObjectMapper mapper = new ObjectMapper();

    public String write(NetworkAuditReport report) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("summary", report.summaryView());
        List<Map<String, Object>> findings = new ArrayList<>();
        for (AuditFinding finding : report.findings()) {
            findings.add(finding.toView());
        }
        root.put("findings", findings);
        List<Map<String, Object>> exposure = new ArrayList<>();
        for (ExposureEntry entry : report.exposure()) {
            exposure.add(entry.toView());
        }
        root.put("exposure", exposure);
        try {
            return mapper.writerWithDefaultPrettyPrinter().writeValueAsString(root);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("JSON 报告序列化失败", e);
        }
    }
}
