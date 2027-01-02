package com.zifang.z.security.redteam.web;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * z-security-redteam 管控面启动器。
 *
 * <p>作为**独立进程**跑本域（开发 / 自测用）；starter 里的
 * {@code RedTeamAutoConfiguration} 通过 {@code META-INF/spring/...AutoConfiguration.imports}
 * 自动装配画像库、能力目录与紫队编排器。
 *
 * @author zifang
 */
@SpringBootApplication
public class ZSecurityRedteamWebApplication {

    public static void main(String[] args) {
        SpringApplication.run(ZSecurityRedteamWebApplication.class, args);
    }
}
