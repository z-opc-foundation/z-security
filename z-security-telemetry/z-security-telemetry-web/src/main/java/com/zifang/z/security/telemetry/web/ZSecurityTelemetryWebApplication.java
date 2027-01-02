package com.zifang.z.security.telemetry.web;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * z-security-telemetry 管控面启动器。
 *
 * <p>作为独立进程跑本域（开发 / 自测 / 前端 dev proxy 指向本进程）；作为库被宿主引用时，
 * 由 starter 的 {@code AutoConfiguration.imports} 挂装配，不需要本类。
 *
 * @author zifang
 */
@SpringBootApplication
public class ZSecurityTelemetryWebApplication {

    public static void main(String[] args) {
        SpringApplication.run(ZSecurityTelemetryWebApplication.class, args);
    }
}
