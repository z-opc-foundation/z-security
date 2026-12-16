package com.zifang.z.security.starter.config;

import com.zifang.z.security.audit.core.service.AuditService;
import com.zifang.z.security.audit.core.service.AuditTraceService;
import com.zifang.z.security.core.mapper.SecurityPolicyMapper;
import com.zifang.z.security.core.service.LocalAuditTraceAdapter;
import com.zifang.z.security.core.service.PersistentPolicyStore;
import com.zifang.z.security.core.service.PolicyLedgerService;
import com.zifang.z.security.core.insight.SecurityInsightService;
import com.zifang.z.security.core.service.SecurityPipeline;
import com.zifang.z.security.core.service.SecurityPolicyRegistry;
import com.zifang.z.security.core.strategy.SecurityStrategyService;
import com.zifang.z.security.core.support.BuiltinSecurityPolicies;
import com.zifang.z.security.mask.core.service.MaskService;
import com.zifang.z.security.sense.core.service.SenseService;
import com.zifang.z.security.watermark.core.service.WatermarkService;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;

/**
 * z-security <b>编排引擎装配</b>（M2 #23 —— 引擎装配只有一处，在 starter，不在 web）。
 *
 * <p><b>依赖引入 {@code -web} 后的装配分工</b>：
 * 四个能力仓的 {@code -web} 模块各自带着自己的引擎自动装配与数据源工厂
 * （各 {@code *StarterAutoConfiguration} 提供 {@code SenseService} / {@code MaskService} /
 * {@code WatermarkService} / {@code AuditService} 等引擎 bean；各 {@code *ModuleDataSource}
 * 管自己的 Mapper 包与 sqlSessionFactory，配置键
 * {@code z.base.db.security-sense|mask|watermark|audit.*}）。
 * 本仓 starter 只装配**编排层自己的东西**：策略注册表 / 策略台账（{@link SecurityModuleDataSource}
 * 只扫 {@code com.zifang.z.security.core.mapper}）/ 流水线 / 策略决策 / 数据计算，
 * 外加一个 {@link LocalAuditTraceAdapter} 桥接 bean（水印 starter 通过
 * {@code ObjectProvider<WatermarkTraceRecorder/Query>} 自动挂上 ⇒ 水印溯源行 {@code WM:}
 * 与编排处理行 {@code SEC:} 走同一个 {@code AuditService}，共享链尾）。
 *
 * <p>装配口径（四段流水线）：
 * <pre>
 *   z-security-sense-web     → SenseService   （识别）
 *   z-security-mask-web      → MaskService    （脱敏）
 *   z-security-watermark-web → WatermarkService（水印，挂溯源台账出口）
 *   z-security-audit-web     → AuditService   （审计，落库）
 * </pre>
 *
 * <p>⚠️ 本装配**不扫描**包树（无 {@code @ComponentScan}）—— 跨域交互按组织口径走 HTTP 边界，
 * 不把别人的 jar 拖进本仓上下文。
 *
 * @author zifang
 */
@AutoConfiguration
@Import(SecurityModuleDataSource.class)
public class SecurityStarterAutoConfiguration {

    /**
     * 溯源台账适配器桥接（水印溯源 SPI ⇄ 审计台账）。
     *
     * <p>水印 starter 的 {@code WatermarkService} 通过 {@code ObjectProvider} 取
     * {@code WatermarkTraceRecorder} / {@code WatermarkTraceQuery}，本 bean 同时实现两者 ⇒
     * 水印行（{@code WM:}）与编排处理行（{@code SEC:}）走**同一个** {@link AuditService}
     * ⇒ 共享同一条哈希链的链尾 ⇒ 链不分叉。
     *
     * @param auditService      审计门面（z-security-audit starter 提供）
     * @param auditTraceService 反查服务（z-security-audit starter 提供）
     * @return 溯源适配器
     */
    @Bean
    @ConditionalOnMissingBean
    public LocalAuditTraceAdapter localAuditTraceAdapter(AuditService auditService,
                                                         AuditTraceService auditTraceService) {
        return new LocalAuditTraceAdapter(auditService, auditTraceService);
    }

    /**
     * 策略注册表（**内置场景集齐 5 个**）。
     *
     * @return 策略注册表
     */
    @Bean
    @ConditionalOnMissingBean
    public SecurityPolicyRegistry securityPolicyRegistry() {
        SecurityPolicyRegistry registry =
                new SecurityPolicyRegistry(SecurityPolicyRegistry.builtinDefault());
        for (com.zifang.z.security.core.domain.SecurityPolicy policy
                : BuiltinSecurityPolicies.all()) {
            registry.register(policy);
        }
        return registry;
    }

    /**
     * 策略台账存储（**落库版**）。
     *
     * <p>⚠️ 直接注入 {@code SecurityPolicyMapper}（不用 {@code @ConditionalOnBean}）——
     * 后者评估时机早于 {@code @MapperScan} 注册 ⇒ 条件恒不成立 ⇒ 服务静默缺失。
     *
     * @param mapper 策略 Mapper
     * @return 台账存储
     */
    @Bean
    @ConditionalOnMissingBean
    public PersistentPolicyStore persistentPolicyStore(SecurityPolicyMapper mapper) {
        return new PersistentPolicyStore(mapper);
    }

    /**
     * 策略台账服务（**发布 / 回滚 / 停用 / 热改**）。
     *
     * @param store 台账存储
     * @return 台账服务
     */
    @Bean
    @ConditionalOnMissingBean
    public PolicyLedgerService policyLedgerService(PersistentPolicyStore store) {
        return new PolicyLedgerService(store);
    }

    /**
     * ★ 启动装载：从台账读生效策略（**台账为空 ⇒ 播种内置策略**）。
     *
     * <p>做这件事的原因是：**不装载的话，台账里改的策略重启就没了**
     * ⇒ 热改只活到下次重启 ⇒ 等于「改了白改」。
     *
     * <p><b>⚠️ 装载失败不阻断启动</b>：台账读不出来（表没建 / 库连不上）
     * ⇒ 保留内置策略继续跑 ⇒ 安全防护不能因为台账故障就整个瘫掉。
     *
     * @param registry 策略注册表
     * @param ledger   策略台账服务
     * @return 装载器（启动后执行一次）
     */
    @Bean
    @ConditionalOnMissingBean
    public PolicyBootstrap policyBootstrap(SecurityPolicyRegistry registry,
                                          PolicyLedgerService ledger) {
        return new PolicyBootstrap(registry, ledger);
    }

    /**
     * 策略决策服务（z-util-strategy 联动：决策包 / 试运行影子 / 灰度 / 可解释轨迹）。
     *
     * @return 策略决策服务
     */
    @Bean
    @ConditionalOnMissingBean
    public SecurityStrategyService securityStrategyService() {
        return new SecurityStrategyService();
    }

    /**
     * 安全事件数据计算服务（z-etl 联动：inline.source → aggregate → collect.sink）。
     *
     * @return 数据计算服务
     */
    @Bean
    @ConditionalOnMissingBean
    public SecurityInsightService securityInsightService() {
        return new SecurityInsightService();
    }

    /**
     * 安全流水线（编排层主入口）。
     *
     * @param senseService     识别服务
     * @param maskService      脱敏服务
     * @param watermarkService 水印服务
     * @param auditService     审计服务
     * @param strategyService  策略决策服务
     * @return 流水线
     */
    @Bean
    @ConditionalOnMissingBean
    public SecurityPipeline securityPipeline(SenseService senseService,
                                            MaskService maskService,
                                            WatermarkService watermarkService,
                                            AuditService auditService,
                                            SecurityStrategyService strategyService) {
        return new SecurityPipeline(senseService, maskService, watermarkService, auditService, strategyService);
    }
}
