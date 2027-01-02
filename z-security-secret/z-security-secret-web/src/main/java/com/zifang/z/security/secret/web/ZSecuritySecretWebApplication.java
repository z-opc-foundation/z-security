package com.zifang.z.security.secret.web;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * z-security-secret 管控面启动器。
 *
 * <p>作为**独立进程**跑本域（开发 / 自测用）；starter 里的
 * {@code SecretAutoConfiguration} 通过 {@code META-INF/spring/...AutoConfiguration.imports}
 * 自动装配规则目录、白名单策略、扫描引擎与三个报告器。
 *
 * @author zifang
 */
@SpringBootApplication
public class ZSecuritySecretWebApplication {

    public static void main(String[] args) {
        SpringApplication.run(ZSecuritySecretWebApplication.class, args);
    }
}
