package com.zifang.z.security.forensics.core.domain;

import java.time.Instant;

/**
 * 时间线条目 —— 把多源事实按时间排成一条线。
 *
 * @param timestamp 时间
 * @param category  类别（事件类别 / 证据类型）
 * @param title     标题
 * @param detail    详情
 * @param source    来源（事件 id / 证据号）
 */
public record TimelineEntry(Instant timestamp, String category, String title, String detail, String source) {
}
