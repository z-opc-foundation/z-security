package com.zifang.z.security.threatintel.core.domain;

import java.time.Instant;

/**
 * 一次 IOC 命中。
 *
 * @param iocId        指标号
 * @param type         指标类型
 * @param iocValue     指标值
 * @param matchedValue 事件里实际命中的值
 * @param eventId      命中事件 id
 * @param confidence   指标可信度
 * @param detectedAt   命中时间
 */
public record IocMatch(
        String iocId,
        IocType type,
        String iocValue,
        String matchedValue,
        String eventId,
        int confidence,
        Instant detectedAt) {
}
