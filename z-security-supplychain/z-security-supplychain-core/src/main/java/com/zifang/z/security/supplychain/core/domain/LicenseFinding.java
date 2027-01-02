package com.zifang.z.security.supplychain.core.domain;

import java.util.List;

/**
 * 许可证判定结果 —— 组件的许可证与策略的比对结论。
 *
 * @param component  组件坐标
 * @param licenses   组件声明的许可证号
 * @param verdict    判定结论
 * @param reason     判定理由
 */
public record LicenseFinding(
        String component,
        List<String> licenses,
        LicenseVerdict verdict,
        String reason) {

    public LicenseFinding {
        if (component == null || component.isBlank()) {
            throw new IllegalArgumentException("组件坐标不能为空");
        }
        if (licenses == null) {
            licenses = List.of();
        }
        licenses = List.copyOf(licenses);
        if (verdict == null) {
            throw new IllegalArgumentException("判定结论不能为空: " + component);
        }
    }
}
