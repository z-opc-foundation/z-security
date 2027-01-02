package com.zifang.z.security.forensics.web;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * z-security-forensics 管控面启动器。
 *
 * <p>作为独立进程跑本域（开发 / 自测 / 管控台用）；引擎 bean 由 starter 的
 * {@code META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports}
 * 自动装配（{@code ForensicsAutoConfiguration}）。
 *
 * @author zifang
 */
@SpringBootApplication
public class ZSecurityForensicsWebApplication {

    public static void main(String[] args) {
        SpringApplication.run(ZSecurityForensicsWebApplication.class, args);
    }
}
