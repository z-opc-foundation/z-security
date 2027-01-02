package com.zifang.z.security.supplychain.web;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * z-security-supplychain 管控面启动器。
 *
 * <p>作为**独立进程**跑本域（开发 / 自测用）；starter 里的
 * {@code SupplyChainAutoConfiguration} 通过 {@code META-INF/spring/...AutoConfiguration.imports}
 * 自动装配漏洞库、许可证策略、准入策略与供应链编排器。
 *
 * @author zifang
 */
@SpringBootApplication
public class ZSecuritySupplychainWebApplication {

    public static void main(String[] args) {
        SpringApplication.run(ZSecuritySupplychainWebApplication.class, args);
    }
}
