package com.zifang.z.security.telemetry.core.source;

import com.zifang.z.security.telemetry.core.domain.DeviceContext;
import com.zifang.z.security.telemetry.core.domain.EndpointEvent;
import com.zifang.z.security.telemetry.core.domain.EventCategory;
import com.zifang.z.security.telemetry.core.spi.TelemetrySource;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 配置漂移遥测源 —— 关键配置文件的指纹。
 *
 * <p>采集一批关键配置文件的 SHA-256，逐个产出 CONFIG 事件（动作 HASH）。
 * 指纹变了就是配置被改过——**这是终端配置类检测的事实基础**，
 * 判定「改得对不对」归 z-security-baseline（基线）与 z-security-detect（规则），本仓只报事实。
 *
 * <p>默认关注：SSH 配置、账户文件、口令文件、内核参数关键项。
 */
public final class ConfigDriftTelemetrySource implements TelemetrySource {

    /** 默认关注的配置路径（可由宿主覆盖）。 */
    public static final List<String> DEFAULT_TARGETS = List.of(
            "/etc/ssh/sshd_config",
            "/etc/passwd",
            "/etc/group",
            "/etc/sudoers",
            "/etc/crontab");

    private final List<String> targets;

    public ConfigDriftTelemetrySource() {
        this(DEFAULT_TARGETS);
    }

    public ConfigDriftTelemetrySource(List<String> targets) {
        this.targets = List.copyOf(targets);
    }

    @Override
    public String name() {
        return "config-drift";
    }

    @Override
    public List<EndpointEvent> collect(DeviceContext device) {
        Instant now = Instant.now();
        List<EndpointEvent> events = new ArrayList<>();
        for (String target : targets) {
            String digest = sha256(target);
            if (digest == null) {
                continue;
            }
            Map<String, String> attributes = new LinkedHashMap<>();
            attributes.put("sha256", digest);
            attributes.put("path", target);
            events.add(new EndpointEvent(
                    "",
                    device.deviceId(),
                    now,
                    EventCategory.CONFIG,
                    "HASH",
                    "config",
                    target,
                    "SUCCESS",
                    attributes,
                    name()));
        }
        return events;
    }

    /** 文件指纹；文件不存在或读不到返回 {@code null}（取不到事实 ≠ 有变化）。 */
    static String sha256(String path) {
        try (InputStream in = Files.newInputStream(Path.of(path))) {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) > 0) {
                digest.update(buffer, 0, read);
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (IOException | NoSuchAlgorithmException | RuntimeException e) {
            return null;
        }
    }
}
