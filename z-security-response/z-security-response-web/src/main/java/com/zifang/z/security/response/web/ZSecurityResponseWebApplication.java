package com.zifang.z.security.response.web;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * z-security-response 管控面启动器。
 *
 * <p>作为**独立进程**跑响应处置引擎的管控面（开发 / 自测用）；作为**库**被宿主引用时，
 * 由 {@code META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports}
 * 里的自动装配类挂装配，不需要本类。
 *
 * @author zifang
 */
@SpringBootApplication
public class ZSecurityResponseWebApplication {

    public static void main(String[] args) {
        SpringApplication.run(ZSecurityResponseWebApplication.class, args);
    }
}
