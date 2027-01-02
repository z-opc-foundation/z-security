package com.zifang.z.security.supplychain.core.engine;

import com.zifang.z.security.supplychain.core.domain.LicenseFinding;
import com.zifang.z.security.supplychain.core.domain.LicensePolicy;
import com.zifang.z.security.supplychain.core.domain.LicenseVerdict;
import com.zifang.z.security.supplychain.core.domain.Sbom;
import com.zifang.z.security.supplychain.core.domain.SbomComponent;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * 许可证判定 —— 组件的许可证能不能进。
 *
 * <p>判定顺序（**先黑后白**）：
 * <ol>
 *   <li>命中禁用清单 ⇒ 禁止；</li>
 *   <li>命中许可清单 ⇒ 许可；</li>
 *   <li>组件没声明许可证 ⇒ 按策略给的未知结论；</li>
 *   <li>声明了但认不出 ⇒ 待复核。</li>
 * </ol>
 *
 * <p>「认不出」与「没声明」分开：前者是**有信息但信息不足**，
 * 后者是**根本没信息**。混为一谈会让统计口径失真。
 */
public final class LicenseClassifier {

    /**
     * 判定全部组件。
     *
     * @param sbom   物料清单
     * @param policy 许可证策略
     * @return 判定结果
     */
    public List<LicenseFinding> classify(Sbom sbom, LicensePolicy policy) {
        if (sbom == null) {
            throw new IllegalArgumentException("清单不能为空");
        }
        if (policy == null) {
            throw new IllegalArgumentException("许可证策略不能为空");
        }
        List<LicenseFinding> out = new ArrayList<>();
        for (SbomComponent component : sbom.components()) {
            out.add(classify(component, policy));
        }
        return out;
    }

    /**
     * 判定单个组件。
     *
     * @param component 组件
     * @param policy    策略
     * @return 判定结果
     */
    public LicenseFinding classify(SbomComponent component, LicensePolicy policy) {
        List<String> licenses = component.licenses();

        for (String license : licenses) {
            if (matches(license, policy.denied())) {
                return new LicenseFinding(component.coordinate(), licenses, LicenseVerdict.DENIED,
                        "命中禁用许可证 " + license);
            }
        }
        for (String license : licenses) {
            if (matches(license, policy.allowed())) {
                return new LicenseFinding(component.coordinate(), licenses, LicenseVerdict.ALLOWED,
                        "命中许可清单 " + license);
            }
        }
        if (licenses.isEmpty()) {
            return new LicenseFinding(component.coordinate(), licenses, policy.unknownVerdict(),
                    "组件未声明许可证，按策略未知结论处理");
        }
        return new LicenseFinding(component.coordinate(), licenses, LicenseVerdict.REVIEW_REQUIRED,
                "声明了许可证但不在许可清单内，需人工确认：" + String.join("、", licenses));
    }

    private static boolean matches(String license, List<String> candidates) {
        if (license == null) {
            return false;
        }
        String normalized = normalize(license);
        for (String candidate : candidates) {
            if (normalize(candidate).equals(normalized)) {
                return true;
            }
        }
        return false;
    }

    /** 许可证号归一化：去空格、大写、只保留 SPDX 形态的字母数字点横杠。 */
    private static String normalize(String value) {
        if (value == null) {
            return "";
        }
        return value.trim().toUpperCase(Locale.ROOT).replaceAll("[^A-Z0-9.\\-]", "");
    }
}
