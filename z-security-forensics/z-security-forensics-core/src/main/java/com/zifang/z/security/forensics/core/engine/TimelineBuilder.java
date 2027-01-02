package com.zifang.z.security.forensics.core.engine;

import com.zifang.z.security.forensics.core.domain.Evidence;
import com.zifang.z.security.forensics.core.domain.TimelineEntry;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * 时间线构建 —— 把多源事实按时间排成一条线。
 *
 * <p>取证时最缺的就是「先后顺序」：谁先动的手、什么时候落下的文件、什么时候起的进程。
 * 事件流（来自采集仓）与证据（来自取证仓）合成一条时间线，复盘才有因果可看。
 */
public final class TimelineBuilder {

    private TimelineBuilder() {
    }

    /**
     * 构建时间线。
     *
     * @param entries   事件条目
     * @param evidences 证据（并入时间线）
     * @return 按时间升序排好的时间线
     */
    public static List<TimelineEntry> build(List<TimelineEntry> entries, List<Evidence> evidences) {
        List<TimelineEntry> merged = new ArrayList<>();
        if (entries != null) {
            merged.addAll(entries);
        }
        if (evidences != null) {
            for (Evidence evidence : evidences) {
                merged.add(new TimelineEntry(
                        evidence.collectedAt(),
                        evidence.type().name(),
                        evidence.type().label() + "：" + evidence.name(),
                        evidence.sha256() == null ? "无摘要" : "sha256=" + evidence.sha256(),
                        evidence.evidenceId()));
            }
        }
        merged.sort(Comparator.comparing(TimelineEntry::timestamp));
        return List.copyOf(merged);
    }

    /** 事件条目便捷构造。 */
    public static TimelineEntry entry(Instant timestamp, String category, String title, String detail, String source) {
        return new TimelineEntry(timestamp, category, title, detail, source);
    }
}
