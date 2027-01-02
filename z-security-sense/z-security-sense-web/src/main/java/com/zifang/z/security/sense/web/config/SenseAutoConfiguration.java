package com.zifang.z.security.sense.web.config;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;

/**
 * z-security-sense <b>管控面（web）自动装配</b>。
 *
 * <p><b>只管部署关切</b>：本域数据源 + 健康检查。
 * <b>引擎装配已拆到 {@code z-security-sense-starter}</b>（M2 #23）——
 * {@link com.zifang.z.security.sense.core.service.SenseService} 由
 * {@code com.zifang.z.security.sense.starter.config.SenseStarterAutoConfiguration} 提供，
 * 本类不再重复定义（重复定义会靠 {@code @ConditionalOnMissingBean} 侥幸让位，但读代码的人会以为有两处真装配）。
 *
 * <p>宿主引用本仓时：只想嵌入识别能力 ⇒ 依赖 {@code z-security-sense-starter}（轻）；
 * 想跑完整管控面 ⇒ 依赖 {@code z-security-sense-web}（它传递带上 starter）。
 *
 * <p>⚠️ 本装配**不扫描**包树（无 {@code @ComponentScan}）—— 跨域交互按组织口径走 HTTP 边界，
 * 不把别人的 jar 拖进本仓上下文。
 *
 * @author zifang
 */
@AutoConfiguration
@Import(SenseModuleDataSource.class)
public class SenseAutoConfiguration {

    /**
     * 本域健康检查（探活用）。
     *
     * @return 健康标识
     */
    @Bean
    @ConditionalOnMissingBean
    public SenseHealthIndicator senseHealthIndicator() {
        return new SenseHealthIndicator("z-security-sense");
    }

    /**
     * 板块资产自上报声明 (4A 资产台账)。实际是否上报听宿主 z.ctc.asset.enabled
     * (z-ctc-asset-starter 装配层闸门), 本 bean 只挂声明, 缺 starter 依赖时也不受影响。
     */
    @org.springframework.context.annotation.Bean("z_security_sense_asset_manifest_provider")
    public SenseAssetManifestProvider zSecuritySenseAssetManifestProvider() {
        return new SenseAssetManifestProvider();
    }
}
