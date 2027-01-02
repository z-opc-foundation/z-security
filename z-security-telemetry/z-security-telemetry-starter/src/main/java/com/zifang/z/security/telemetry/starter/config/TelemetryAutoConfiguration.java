package com.zifang.z.security.telemetry.starter.config;

import com.zifang.z.security.telemetry.core.engine.EventDeduplicator;
import com.zifang.z.security.telemetry.core.engine.TelemetryCollector;
import com.zifang.z.security.telemetry.core.report.NdjsonExporter;
import com.zifang.z.security.telemetry.core.spi.CommandRunner;
import com.zifang.z.security.telemetry.core.spi.LocalCommandRunner;
import com.zifang.z.security.telemetry.core.spi.TelemetrySource;
import com.zifang.z.security.telemetry.core.source.ConfigDriftTelemetrySource;
import com.zifang.z.security.telemetry.core.source.LoginTelemetrySource;
import com.zifang.z.security.telemetry.core.source.PortTelemetrySource;
import com.zifang.z.security.telemetry.core.source.ProcessTelemetrySource;
import com.zifang.z.security.telemetry.core.source.ServiceTelemetrySource;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

import java.util.List;

/**
 * 自动装配 —— 宿主放一个 starter jar 就能采终端事实。
 *
 * <p>每个探测器都是 {@code @ConditionalOnMissingBean}：宿主想换成自己的探测器（接常驻 agent 或
 * 接自己的数据源）时，直接注册 bean 覆盖即可。
 */
@AutoConfiguration
public class TelemetryAutoConfiguration {

    /** 命令执行器。 */
    @Bean
    @ConditionalOnMissingBean
    public CommandRunner telemetryCommandRunner() {
        return new LocalCommandRunner();
    }

    /** 进程探测器。 */
    @Bean
    @ConditionalOnMissingBean(name = "processTelemetrySource")
    public TelemetrySource processTelemetrySource(CommandRunner runner) {
        return new ProcessTelemetrySource(runner);
    }

    /** 监听端口探测器。 */
    @Bean
    @ConditionalOnMissingBean(name = "portTelemetrySource")
    public TelemetrySource portTelemetrySource(CommandRunner runner) {
        return new PortTelemetrySource(runner);
    }

    /** 登录会话探测器。 */
    @Bean
    @ConditionalOnMissingBean(name = "loginTelemetrySource")
    public TelemetrySource loginTelemetrySource(CommandRunner runner) {
        return new LoginTelemetrySource(runner);
    }

    /** 服务状态探测器。 */
    @Bean
    @ConditionalOnMissingBean(name = "serviceTelemetrySource")
    public TelemetrySource serviceTelemetrySource(CommandRunner runner) {
        return new ServiceTelemetrySource(runner);
    }

    /** 配置漂移探测器。 */
    @Bean
    @ConditionalOnMissingBean(name = "configDriftTelemetrySource")
    public TelemetrySource configDriftTelemetrySource() {
        return new ConfigDriftTelemetrySource();
    }

    /** 去重器（跨轮状态可保留，宿主可把它做成有状态 bean）。 */
    @Bean
    @ConditionalOnMissingBean
    public EventDeduplicator telemetryEventDeduplicator() {
        return new EventDeduplicator();
    }

    /** 采集编排器。 */
    @Bean
    @ConditionalOnMissingBean
    public TelemetryCollector telemetryCollector(List<TelemetrySource> sources, EventDeduplicator deduplicator) {
        return new TelemetryCollector(sources, deduplicator);
    }

    /** NDJSON 导出器。 */
    @Bean
    @ConditionalOnMissingBean
    public NdjsonExporter telemetryNdjsonExporter() {
        return new NdjsonExporter();
    }
}
