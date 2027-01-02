package com.zifang.z.security.supplychain.core.domain;

import java.util.List;

/**
 * 许可证策略 —— 哪些许可证能进、哪些不能进。
 *
 * <p>策略是**白名单 + 黑名单**两边都有：黑名单命中直接拒绝，
 * 白名单命中放行，剩下的一律**待复核**——不在白名单里的不自动放行。
 *
 * @param allowed         许可清单（SPDX 号，大小写不敏感）
 * @param denied          禁用清单（SPDX 号，大小写不敏感）
 * @param unknownVerdict  认不出 / 没声明时的结论
 */
public record LicensePolicy(
        List<String> allowed,
        List<String> denied,
        LicenseVerdict unknownVerdict) {

    public LicensePolicy {
        if (allowed == null) {
            allowed = List.of();
        }
        if (denied == null) {
            denied = List.of();
        }
        allowed = List.copyOf(allowed);
        denied = List.copyOf(denied);
        if (unknownVerdict == null) {
            unknownVerdict = LicenseVerdict.REVIEW_REQUIRED;
        }
    }
}
