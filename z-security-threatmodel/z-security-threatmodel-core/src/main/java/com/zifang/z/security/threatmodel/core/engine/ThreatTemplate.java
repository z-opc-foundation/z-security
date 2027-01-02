package com.zifang.z.security.threatmodel.core.engine;

import com.zifang.z.security.threatmodel.core.domain.DfdElement;
import com.zifang.z.security.threatmodel.core.domain.DfdElementKind;
import com.zifang.z.security.threatmodel.core.domain.DfdFlow;
import com.zifang.z.security.threatmodel.core.domain.DreadScore;
import com.zifang.z.security.threatmodel.core.domain.StrideCategory;

import java.util.ArrayList;
import java.util.List;

/**
 * 威胁模板 —— 「什么样的流 × 哪一类 STRIDE ⇒ 什么样的攻击面」。
 *
 * <p>模板是**知识库**：把「外部实体 → 内部服务，且未加密」这类形状，
 * 映射到「假冒 / 篡改 / 信息泄露三类候选威胁」的具体描述与初值打分。
 * 模板由 YAML 装载，规则改起来不用改代码。
 */
public final class ThreatTemplate {

    private final StrideCategory category;
    private final String fromKind;
    private final String toKind;
    private final boolean requireBoundaryCrossing;
    private final boolean requireUnencrypted;
    private final String attackVector;
    private final String description;
    private final int baseDamage;
    private final int baseReproducibility;
    private final int baseExploitability;
    private final int baseAffectedUsers;
    private final int baseDiscoverability;
    private final int baseConfidence;

    /**
     * 构造模板。
     *
     * @param category             威胁类别
     * @param fromKind             源元素类型（空 = 不限）
     * @param toKind               目标元素类型（空 = 不限）
     * @param requireBoundaryCrossing 是否必须跨信任边界
     * @param requireUnencrypted   是否必须未加密
     * @param attackVector         攻击向量
     * @param description          描述模板（{from} {to} {data} 会被替换）
     * @param scores               五维初值
     * @param baseConfidence       置信度初值
     */
    public ThreatTemplate(
            StrideCategory category,
            String fromKind,
            String toKind,
            boolean requireBoundaryCrossing,
            boolean requireUnencrypted,
            String attackVector,
            String description,
            int[] scores,
            int baseConfidence) {
        if (category == null) {
            throw new IllegalArgumentException("威胁模板必须带类别");
        }
        if (scores == null || scores.length != 5) {
            throw new IllegalArgumentException("威胁模板必须带五个维度的初值");
        }
        this.category = category;
        this.fromKind = fromKind;
        this.toKind = toKind;
        this.requireBoundaryCrossing = requireBoundaryCrossing;
        this.requireUnencrypted = requireUnencrypted;
        this.attackVector = attackVector;
        this.description = description;
        this.baseDamage = scores[0];
        this.baseReproducibility = scores[1];
        this.baseExploitability = scores[2];
        this.baseAffectedUsers = scores[3];
        this.baseDiscoverability = scores[4];
        this.baseConfidence = baseConfidence;
    }

    /** 适用类别。 */
    public StrideCategory category() {
        return category;
    }

    /** 该模板是否适用于这条流。 */
    public boolean matches(DfdFlow flow, DfdElement from, DfdElement to) {
        if (fromKind != null && !fromKind.isBlank()) {
            if (from == null || !fromKind.equalsIgnoreCase(from.kind().name())) {
                return false;
            }
        }
        if (toKind != null && !toKind.isBlank()) {
            if (to == null || !toKind.equalsIgnoreCase(to.kind().name())) {
                return false;
            }
        }
        if (requireBoundaryCrossing && !flow.crossesBoundary()) {
            return false;
        }
        if (requireUnencrypted && flow.encrypted()) {
            return false;
        }
        return true;
    }

    /** 攻击向量。 */
    public String attackVector() {
        return attackVector;
    }

    /** 拼出具体描述。 */
    public String description(DfdFlow flow, DfdElement from, DfdElement to) {
        String text = description == null ? "" : description;
        text = text.replace("{from}", from == null ? flow.from() : from.name());
        text = text.replace("{to}", to == null ? flow.to() : to.name());
        text = text.replace("{data}", flow.data());
        text = text.replace("{protocol}", flow.protocol() == null ? "未标注" : flow.protocol());
        return text;
    }

    /** 依据流特征微调后的 DREAD 打分。 */
    public DreadScore score(DfdFlow flow, DfdElement from, DfdElement to) {
        int damage = baseDamage;
        int exploitability = baseExploitability;
        int confidence = baseConfidence;
        // 跨信任边界 ⇒ 攻击面更大、可利用性更高
        if (flow.crossesBoundary()) {
            damage += 1;
            exploitability += 1;
            confidence += 10;
        }
        // 未加密 ⇒ 信息泄露那一类更严重
        if (!flow.encrypted() && category == StrideCategory.INFORMATION_DISCLOSURE) {
            damage += 1;
            confidence += 10;
        }
        // 外部实体是数据来源 ⇒ 假冒更突出
        if (from != null && from.kind() == DfdElementKind.EXTERNAL_ENTITY
                && category == StrideCategory.SPOOFING) {
            exploitability += 1;
            confidence += 10;
        }
        // 落到数据存储 ⇒ 篡改更突出
        if (to != null && to.kind() == DfdElementKind.DATA_STORE
                && category == StrideCategory.TAMPERING) {
            damage += 1;
            confidence += 10;
        }
        return new DreadScore(clamp(damage), clamp(baseReproducibility), clamp(exploitability),
                clamp(baseAffectedUsers), clamp(baseDiscoverability));
    }

    /** 依据流特征微调后的置信度。 */
    public int confidence(DfdFlow flow, DfdElement from, DfdElement to) {
        return clampConfidence(baseConfidence + (flow.crossesBoundary() ? 10 : 0)
                + (!flow.encrypted() ? 5 : 0));
    }

    /** 适用条件摘要（报告用）。 */
    public List<String> conditions() {
        List<String> list = new ArrayList<>();
        if (fromKind != null && !fromKind.isBlank()) {
            list.add("源=" + fromKind);
        }
        if (toKind != null && !toKind.isBlank()) {
            list.add("目标=" + toKind);
        }
        if (requireBoundaryCrossing) {
            list.add("跨信任边界");
        }
        if (requireUnencrypted) {
            list.add("未加密");
        }
        return list;
    }

    private static int clamp(int v) {
        return Math.max(1, Math.min(10, v));
    }

    /** 置信度是 0-100，和 DREAD 的 1-10 不是同一个量纲，不能共用一个夹取函数。 */
    private static int clampConfidence(int v) {
        return Math.max(0, Math.min(100, v));
    }
}
