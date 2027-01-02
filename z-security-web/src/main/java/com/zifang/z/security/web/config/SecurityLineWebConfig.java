package com.zifang.z.security.web.config;

import com.zifang.z.security.baseline.web.api.BaselineApiController;
import com.zifang.z.security.cloud.web.api.CloudApiController;
import com.zifang.z.security.compliance.web.api.ComplianceApiController;
import com.zifang.z.security.detect.web.api.DetectApiController;
import com.zifang.z.security.forensics.web.api.ForensicsApiController;
import com.zifang.z.security.llm.web.api.LlmApiController;
import com.zifang.z.security.network.web.api.NetworkApiController;
import com.zifang.z.security.redteam.web.api.RedteamApiController;
import com.zifang.z.security.response.web.api.ResponseApiController;
import com.zifang.z.security.secret.web.api.SecretApiController;
import com.zifang.z.security.supplychain.web.api.SupplychainApiController;
import com.zifang.z.security.telemetry.web.api.TelemetryApiController;
import com.zifang.z.security.telemetry.web.api.TelemetryInsightController;
import com.zifang.z.security.telemetry.web.insight.TelemetryInsightService;
import com.zifang.z.security.threatintel.web.api.ThreatIntelApiController;
import com.zifang.z.security.threatmodel.web.api.ThreatmodelApiController;
import com.zifang.z.security.vuln.web.api.VulnApiController;
import com.zifang.z.security.baseline.starter.config.BaselineAutoConfiguration;
import com.zifang.z.security.cloud.starter.config.CloudSecurityAutoConfiguration;
import com.zifang.z.security.compliance.starter.config.ComplianceAutoConfiguration;
import com.zifang.z.security.detect.starter.config.DetectAutoConfiguration;
import com.zifang.z.security.forensics.starter.config.ForensicsAutoConfiguration;
import com.zifang.z.security.llm.starter.config.LlmSecurityAutoConfiguration;
import com.zifang.z.security.network.starter.config.NetworkAutoConfiguration;
import com.zifang.z.security.redteam.starter.config.RedTeamAutoConfiguration;
import com.zifang.z.security.response.starter.config.ResponseAutoConfiguration;
import com.zifang.z.security.secret.starter.config.SecretAutoConfiguration;
import com.zifang.z.security.supplychain.starter.config.SupplyChainAutoConfiguration;
import com.zifang.z.security.telemetry.starter.config.TelemetryAutoConfiguration;
import com.zifang.z.security.threatintel.starter.config.ThreatIntelAutoConfiguration;
import com.zifang.z.security.threatmodel.starter.config.ThreatModelAutoConfiguration;
import com.zifang.z.security.vuln.starter.config.VulnAutoConfiguration;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;

/**
 * 安全线 15 个能力子模块管控面控制器接入（各子模块 web 未提供 AutoConfiguration.imports）。
 * 只登记控制器与遥测洞察服务；各仓全局 ApiExceptionHandler 不引入，错误体沿用宿主统一口径。
 */
@Configuration(proxyBeanMethods = false)
@Import({
        BaselineApiController.class,
        CloudApiController.class,
        ComplianceApiController.class,
        DetectApiController.class,
        ForensicsApiController.class,
        LlmApiController.class,
        NetworkApiController.class,
        RedteamApiController.class,
        ResponseApiController.class,
        SecretApiController.class,
        SupplychainApiController.class,
        TelemetryApiController.class,
        TelemetryInsightController.class,
        TelemetryInsightService.class,
        ThreatIntelApiController.class,
        ThreatmodelApiController.class,
        VulnApiController.class,
        BaselineAutoConfiguration.class,
        CloudSecurityAutoConfiguration.class,
        ComplianceAutoConfiguration.class,
        DetectAutoConfiguration.class,
        ForensicsAutoConfiguration.class,
        LlmSecurityAutoConfiguration.class,
        NetworkAutoConfiguration.class,
        RedTeamAutoConfiguration.class,
        ResponseAutoConfiguration.class,
        SecretAutoConfiguration.class,
        SupplyChainAutoConfiguration.class,
        TelemetryAutoConfiguration.class,
        ThreatIntelAutoConfiguration.class,
        ThreatModelAutoConfiguration.class,
        VulnAutoConfiguration.class
})
public class SecurityLineWebConfig {
}
