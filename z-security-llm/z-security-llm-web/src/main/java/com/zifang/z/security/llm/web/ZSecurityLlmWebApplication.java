package com.zifang.z.security.llm.web;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * z-security-llm 管控面启动器。
 *
 * <p>作为**独立进程**跑本域（开发 / 自测 / 管控台联调用）；引擎 bean 由
 * {@code z-security-llm-starter} 的 {@code META-INF/spring/...AutoConfiguration.imports}
 * 自动装配进来，本类只负责把 Web 层拉起来。
 *
 * @author zifang
 */
@SpringBootApplication
public class ZSecurityLlmWebApplication {

    public static void main(String[] args) {
        SpringApplication.run(ZSecurityLlmWebApplication.class, args);
    }
}
