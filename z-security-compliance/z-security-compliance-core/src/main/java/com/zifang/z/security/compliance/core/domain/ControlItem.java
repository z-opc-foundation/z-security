package com.zifang.z.security.compliance.core.domain;

import java.util.List;

/**
 * 合规控制项 —— 控制项库中的一条（等保 2.0 一个条款 / ISO 27001 一个 Annex A 控制）。
 *
 * <p>关键字段说明：
 * <ul>
 *   <li>{@code minLevel}：适用等级（等保 2.0 为 1-4；ISO 27001 无等级 ⇒ 0 表示「全等级通用」）；
 *       评估时只有 {@code minLevel <= targetLevel}（或 minLevel==0）的控制项纳入；</li>
 *   <li>{@code mapsTo}：可映射的 finding 类型（kind）清单 —— 引擎按 kind 匹配证据；</li>
 *   <li>{@code severity}：控制项声明的缺口严重度（缺口严重度派生时的下限，只升不降）。</li>
 * </ul>
 *
 * @param controlId   控制项编号（如 8.1.2.1 / A.9.4.1），库内唯一
 * @param framework   所属框架
 * @param title       标题
 * @param requirement 要求原文要点
 * @param category    分类（如 安全通信网络 / 访问控制）
 * @param minLevel    适用最低等级（等保 1-4；0=不区分等级）
 * @param severity    缺口严重度（控制项声明值）
 * @param mapsTo      可映射的 finding kind 列表
 * @param guidance    证据提示 / 整改指引（可空）
 */
public record ControlItem(
        String controlId,
        ComplianceFramework framework,
        String title,
        String requirement,
        String category,
        int minLevel,
        EvidenceSeverity severity,
        List<String> mapsTo,
        String guidance) {

    public ControlItem {
        if (controlId == null || controlId.isBlank()) {
            throw new IllegalArgumentException("控制项编号 controlId 不能为空");
        }
        if (framework == null) {
            throw new IllegalArgumentException("控制项 framework 不能为空: " + controlId);
        }
        if (title == null || title.isBlank()) {
            throw new IllegalArgumentException("控制项标题 title 不能为空: " + controlId);
        }
        if (requirement == null || requirement.isBlank()) {
            throw new IllegalArgumentException("控制项要求 requirement 不能为空: " + controlId);
        }
        if (category == null || category.isBlank()) {
            throw new IllegalArgumentException("控制项分类 category 不能为空: " + controlId);
        }
        if (minLevel < 0 || minLevel > 4) {
            throw new IllegalArgumentException("适用等级 minLevel 必须在 0-4 之间: " + controlId + " = " + minLevel);
        }
        if (severity == null) {
            throw new IllegalArgumentException("控制项缺口严重度 severity 不能为空: " + controlId);
        }
        if (mapsTo == null) {
            throw new IllegalArgumentException("控制项映射 mapsTo 不能为空（可为空列表）: " + controlId);
        }
        java.util.ArrayList<String> kinds = new java.util.ArrayList<>();
        for (String k : mapsTo) {
            if (k == null || k.isBlank()) {
                throw new IllegalArgumentException("控制项映射 mapsTo 里不能有空 kind: " + controlId);
            }
            kinds.add(k.trim());
        }
        mapsTo = List.copyOf(kinds);
    }

    /** 该控制项在给定评估等级下是否适用（minLevel==0 视为全等级通用）。 */
    public boolean appliesTo(int targetLevel) {
        return minLevel == 0 || minLevel <= targetLevel;
    }
}
