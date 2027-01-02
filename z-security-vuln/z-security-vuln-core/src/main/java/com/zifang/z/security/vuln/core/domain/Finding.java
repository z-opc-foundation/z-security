package com.zifang.z.security.vuln.core.domain;

import java.time.Instant;
import java.util.Objects;

/**
 * Finding —— 一条「某个漏洞落在某台资产上」的处置记录。
 *
 * <p>不可变对象：状态迁移由引擎产出新实例（原实例不动），update 用 wither。
 *
 * @param findingId            finding 标识（唯一）
 * @param vulnId               漏洞号（必须存在于漏洞目录）
 * @param assetId              资产标识（必须存在于资产目录）
 * @param status               处置状态
 * @param detectedAt           发现时间
 * @param dueAt                SLA 到期时间（可空：triage 后按策略定；UNKNOWN 级别不给 SLA）
 * @param remediatedAt         标记 FIXED 的时间（可空）
 * @param verifiedAt           复测通过（VERIFIED）的时间（可空）
 * @param acceptedUntil        接受风险的到期时间（ACCEPTED_RISK 必填，必须晚于当前时间）
 * @param acceptedReason       接受风险的理由（可空）
 * @param falsePositiveReason  标记误报的理由（FALSE_POSITIVE 必填）
 * @param note                 备注
 */
public final class Finding {

    private final String findingId;
    private final String vulnId;
    private final String assetId;
    private final RemediationStatus status;
    private final Instant detectedAt;
    private final Instant dueAt;
    private final Instant remediatedAt;
    private final Instant verifiedAt;
    private final Instant acceptedUntil;
    private final String acceptedReason;
    private final String falsePositiveReason;
    private final String note;

    public Finding(String findingId, String vulnId, String assetId, RemediationStatus status,
                   Instant detectedAt, Instant dueAt, Instant remediatedAt, Instant verifiedAt,
                   Instant acceptedUntil, String acceptedReason, String falsePositiveReason, String note) {
        if (findingId == null || findingId.isBlank()) {
            throw new IllegalArgumentException("findingId 不能为空");
        }
        if (vulnId == null || vulnId.isBlank()) {
            throw new IllegalArgumentException("vulnId 不能为空: " + findingId);
        }
        if (assetId == null || assetId.isBlank()) {
            throw new IllegalArgumentException("assetId 不能为空: " + findingId);
        }
        if (status == null) {
            throw new IllegalArgumentException("处置状态 status 不能为空: " + findingId);
        }
        if (detectedAt == null) {
            throw new IllegalArgumentException("发现时间 detectedAt 不能为空: " + findingId);
        }
        this.findingId = findingId;
        this.vulnId = vulnId;
        this.assetId = assetId;
        this.status = status;
        this.detectedAt = detectedAt;
        this.dueAt = dueAt;
        this.remediatedAt = remediatedAt;
        this.verifiedAt = verifiedAt;
        this.acceptedUntil = acceptedUntil;
        this.acceptedReason = acceptedReason;
        this.falsePositiveReason = falsePositiveReason;
        this.note = note;
    }

    public String findingId() {
        return findingId;
    }

    public String vulnId() {
        return vulnId;
    }

    public String assetId() {
        return assetId;
    }

    public RemediationStatus status() {
        return status;
    }

    public Instant detectedAt() {
        return detectedAt;
    }

    public Instant dueAt() {
        return dueAt;
    }

    public Instant remediatedAt() {
        return remediatedAt;
    }

    public Instant verifiedAt() {
        return verifiedAt;
    }

    public Instant acceptedUntil() {
        return acceptedUntil;
    }

    public String acceptedReason() {
        return acceptedReason;
    }

    public String falsePositiveReason() {
        return falsePositiveReason;
    }

    public String note() {
        return note;
    }

    /** 换状态（只应由引擎的状态机调用）。 */
    public Finding withStatus(RemediationStatus newStatus) {
        return new Finding(findingId, vulnId, assetId, newStatus, detectedAt, dueAt, remediatedAt, verifiedAt,
                acceptedUntil, acceptedReason, falsePositiveReason, note);
    }

    public Finding withDueAt(Instant newDueAt) {
        return new Finding(findingId, vulnId, assetId, status, detectedAt, newDueAt, remediatedAt, verifiedAt,
                acceptedUntil, acceptedReason, falsePositiveReason, note);
    }

    public Finding withRemediatedAt(Instant newRemediatedAt) {
        return new Finding(findingId, vulnId, assetId, status, detectedAt, dueAt, newRemediatedAt, verifiedAt,
                acceptedUntil, acceptedReason, falsePositiveReason, note);
    }

    public Finding withVerifiedAt(Instant newVerifiedAt) {
        return new Finding(findingId, vulnId, assetId, status, detectedAt, dueAt, remediatedAt, newVerifiedAt,
                acceptedUntil, acceptedReason, falsePositiveReason, note);
    }

    public Finding withAcceptedUntil(Instant newAcceptedUntil) {
        return new Finding(findingId, vulnId, assetId, status, detectedAt, dueAt, remediatedAt, verifiedAt,
                newAcceptedUntil, acceptedReason, falsePositiveReason, note);
    }

    public Finding withAcceptedReason(String newAcceptedReason) {
        return new Finding(findingId, vulnId, assetId, status, detectedAt, dueAt, remediatedAt, verifiedAt,
                acceptedUntil, newAcceptedReason, falsePositiveReason, note);
    }

    public Finding withFalsePositiveReason(String newFalsePositiveReason) {
        return new Finding(findingId, vulnId, assetId, status, detectedAt, dueAt, remediatedAt, verifiedAt,
                acceptedUntil, acceptedReason, newFalsePositiveReason, note);
    }

    public Finding withNote(String newNote) {
        return new Finding(findingId, vulnId, assetId, status, detectedAt, dueAt, remediatedAt, verifiedAt,
                acceptedUntil, acceptedReason, falsePositiveReason, newNote);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof Finding other)) {
            return false;
        }
        return Objects.equals(findingId, other.findingId)
                && Objects.equals(vulnId, other.vulnId)
                && Objects.equals(assetId, other.assetId)
                && status == other.status
                && Objects.equals(detectedAt, other.detectedAt)
                && Objects.equals(dueAt, other.dueAt)
                && Objects.equals(remediatedAt, other.remediatedAt)
                && Objects.equals(verifiedAt, other.verifiedAt)
                && Objects.equals(acceptedUntil, other.acceptedUntil)
                && Objects.equals(acceptedReason, other.acceptedReason)
                && Objects.equals(falsePositiveReason, other.falsePositiveReason)
                && Objects.equals(note, other.note);
    }

    @Override
    public int hashCode() {
        return Objects.hash(findingId, vulnId, assetId, status, detectedAt, dueAt, remediatedAt, verifiedAt,
                acceptedUntil, acceptedReason, falsePositiveReason, note);
    }

    @Override
    public String toString() {
        return "Finding{" + findingId + ", " + vulnId + "@" + assetId + ", " + status
                + (dueAt == null ? "" : ", dueAt=" + dueAt) + "}";
    }
}
