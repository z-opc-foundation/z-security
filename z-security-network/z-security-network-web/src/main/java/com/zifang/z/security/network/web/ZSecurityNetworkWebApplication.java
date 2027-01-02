package com.zifang.z.security.network.web;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * z-security-network 管控面启动器。
 *
 * <p>作为**独立进程**跑本域（开发 / 自测用）；starter 里的
 * {@code NetworkAutoConfiguration} 通过 {@code META-INF/spring/...AutoConfiguration.imports}
 * 自动装配审计引擎、样例装载器与报告器。
 *
 * @author zifang
 */
@SpringBootApplication
public class ZSecurityNetworkWebApplication {

    public static void main(String[] args) {
        SpringApplication.run(ZSecurityNetworkWebApplication.class, args);
    }
}
