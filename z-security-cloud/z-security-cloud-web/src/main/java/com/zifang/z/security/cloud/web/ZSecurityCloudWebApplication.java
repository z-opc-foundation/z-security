package com.zifang.z.security.cloud.web;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * z-security-cloud 管控面启动器。
 *
 * <p>作为**独立进程**跑本域（开发 / 自测用）；starter 里的
 * {@code CloudSecurityAutoConfiguration} 通过 {@code META-INF/spring/...AutoConfiguration.imports}
 * 自动装配 CSPM 检查器、CIEM 分析器、暴露路径推演器、审计编排器、样例装载器与三个报告器。
 *
 * @author zifang
 */
@SpringBootApplication
public class ZSecurityCloudWebApplication {

    public static void main(String[] args) {
        SpringApplication.run(ZSecurityCloudWebApplication.class, args);
    }
}
