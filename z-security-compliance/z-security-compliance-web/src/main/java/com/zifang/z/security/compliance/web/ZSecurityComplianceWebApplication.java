package com.zifang.z.security.compliance.web;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * z-security-compliance 管控面启动器。
 *
 * <p>作为**独立进程**跑本域（开发 / 自测用）；starter 里的
 * {@code ComplianceAutoConfiguration} 通过 {@code META-INF/spring/...AutoConfiguration.imports}
 * 自动装配合规评估引擎与三套报告器。
 *
 * @author zifang
 */
@SpringBootApplication
public class ZSecurityComplianceWebApplication {

    public static void main(String[] args) {
        SpringApplication.run(ZSecurityComplianceWebApplication.class, args);
    }
}
