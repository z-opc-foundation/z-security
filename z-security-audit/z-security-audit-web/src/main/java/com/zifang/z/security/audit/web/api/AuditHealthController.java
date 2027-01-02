package com.zifang.z.security.audit.web.api;

import com.zifang.z.security.audit.web.config.AuditHealthIndicator;
import com.zifang.z.meta.api.annotation.BizApi;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 本域健康检查端点（前缀 {@code /api/audit/health}）。
 *
 * @author zifang
 */
@RestController
@RequestMapping("/api/audit")
public class AuditHealthController {

    private final AuditHealthIndicator healthIndicator;

    public AuditHealthController(AuditHealthIndicator healthIndicator) {
        this.healthIndicator = healthIndicator;
    }

    /**
     * 健康检查。
     *
     * @return 健康信息
     */
    @GetMapping("/health")
    @BizApi(summary = "健康检查", description = "健康检查。", tags = { "z-security-audit" })
    public Map<String, Object> health() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("component", healthIndicator.getComponent());
        body.put("status", healthIndicator.getStatus());
        return body;
    }
}



