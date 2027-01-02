package com.zifang.z.security.network.core.domain;

/** 网络区域。trust 越大越可信；internetFacing=true 表示公网可达边界。 */
public record Zone(String zoneId, String name, int trust, boolean internetFacing) {
    public Zone {
        if (zoneId == null || zoneId.isBlank()) {
            throw new IllegalArgumentException("zoneId 不能为空");
        }
        if (trust < 0 || trust > 100) {
            throw new IllegalArgumentException("trust 必须在 0..100：" + trust);
        }
        name = name == null ? zoneId : name;
    }
}
