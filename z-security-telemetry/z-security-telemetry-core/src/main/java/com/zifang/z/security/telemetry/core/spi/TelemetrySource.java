package com.zifang.z.security.telemetry.core.spi;

import com.zifang.z.security.telemetry.core.domain.DeviceContext;
import com.zifang.z.security.telemetry.core.domain.EndpointEvent;

import java.util.List;

/**
 * 遥测源 SPI —— 一个探测器产一类事实。
 *
 * <p>每个实现只负责一类数据源（进程 / 端口 / 登录 / 服务 / 配置漂移），
 * 采集编排器把多个源的结果合批。探测器不跨类取数，避免一个源失败拖垮整批。
 */
public interface TelemetrySource {

    /** 探测器名（写进事件的 source 字段，便于溯源与排障）。 */
    String name();

    /**
     * 采集本机事实。
     *
     * @param device 设备上下文
     * @return 事件列表；采集失败返回空列表（不抛异常——一个源挂掉不能带倒整批）
     */
    List<EndpointEvent> collect(DeviceContext device);
}
