package com.zifang.z.security.vuln.web;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * z-security-vuln 管控面启动器。
 *
 * <p>作为**独立进程**跑本域（开发 / 自测用）；starter 里的
 * {@code VulnAutoConfiguration} 通过 {@code META-INF/spring/...AutoConfiguration.imports}
 * 自动装配 SLA 策略、漏洞/资产目录、脆弱性处置引擎与三个报告器。
 *
 * @author zifang
 */
@SpringBootApplication
public class ZSecurityVulnWebApplication {

    public static void main(String[] args) {
        SpringApplication.run(ZSecurityVulnWebApplication.class, args);
    }
}
