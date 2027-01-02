package com.zifang.z.security.telemetry.core.domain;

/**
 * 设备上下文 —— 采集时的「这台机器是谁」。
 *
 * @param deviceId 设备唯一标识（默认取主机名，可被宿主覆盖成资产编号）
 * @param hostname 主机名
 * @param os       操作系统标识（linux / macos / windows）
 */
public record DeviceContext(String deviceId, String hostname, String os) {

    public DeviceContext {
        if (deviceId == null || deviceId.isBlank()) {
            throw new IllegalArgumentException("设备 id 不能为空");
        }
        if (hostname == null || hostname.isBlank()) {
            hostname = deviceId;
        }
        if (os == null || os.isBlank()) {
            os = "unknown";
        }
    }

    /** 以主机名作为设备 id 的便捷构造。 */
    public static DeviceContext ofHostname(String hostname) {
        return new DeviceContext(hostname, hostname, System.getProperty("os.name", "unknown").toLowerCase(java.util.Locale.ROOT));
    }
}
