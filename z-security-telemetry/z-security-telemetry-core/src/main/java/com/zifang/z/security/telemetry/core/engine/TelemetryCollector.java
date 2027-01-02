package com.zifang.z.security.telemetry.core.engine;

import com.zifang.z.security.telemetry.core.domain.DeviceContext;
import com.zifang.z.security.telemetry.core.domain.EndpointEvent;
import com.zifang.z.security.telemetry.core.domain.TelemetryBatch;
import com.zifang.z.security.telemetry.core.spi.TelemetrySource;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * 采集编排器 —— 多个探测器合成一批事件。
 *
 * <p>三条纪律：
 * <ol>
 *   <li><b>一个源挂掉不拖垮整批</b>：每个源独立 try/catch，失败只丢那源的产出；</li>
 *   <li><b>只去重不丢弃事实</b>：去重层负责「同事实不重复、变化必上报」；</li>
 *   <li><b>事件 id 在这里补齐</b>：探测器造事实，去重层按内容派生 id。</li>
 * </ol>
 */
public final class TelemetryCollector {

    private final List<TelemetrySource> sources;
    private final EventDeduplicator deduplicator;

    public TelemetryCollector(List<TelemetrySource> sources) {
        this(sources, new EventDeduplicator());
    }

    public TelemetryCollector(List<TelemetrySource> sources, EventDeduplicator deduplicator) {
        this.sources = List.copyOf(sources);
        this.deduplicator = deduplicator;
    }

    /**
     * 采集一批。
     *
     * @param device 设备上下文
     * @return 采集批次
     */
    public TelemetryBatch collect(DeviceContext device) {
        List<EndpointEvent> raw = new ArrayList<>();
        for (TelemetrySource source : sources) {
            try {
                raw.addAll(source.collect(device));
            } catch (RuntimeException e) {
                // 单源失败只丢该源，不影响其余（采集面「不拖垮主链路」口径）。
                continue;
            }
        }
        return new TelemetryBatch(device.deviceId(), Instant.now(), deduplicator.deduplicate(raw));
    }

    /** 已装载的探测器。 */
    public List<TelemetrySource> sources() {
        return sources;
    }
}
