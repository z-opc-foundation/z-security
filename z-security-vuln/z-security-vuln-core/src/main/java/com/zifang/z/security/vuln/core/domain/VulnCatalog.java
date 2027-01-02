package com.zifang.z.security.vuln.core.domain;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 漏洞目录 + 资产目录（只读快照）。
 *
 * <p>finding 必须落在这两个目录里的资产/漏洞上；目录外的 id 一律拒绝（注册期校验）。
 */
public final class VulnCatalog {

    private final Map<String, Vulnerability> vulnerabilities = new LinkedHashMap<>();
    private final Map<String, Asset> assets = new LinkedHashMap<>();

    /**
     * 构建目录。
     *
     * @param vulnerabilities 漏洞条目
     * @param assets          资产条目
     */
    public VulnCatalog(Iterable<Vulnerability> vulnerabilities, Iterable<Asset> assets) {
        if (vulnerabilities == null || assets == null) {
            throw new IllegalArgumentException("漏洞目录与资产目录都不能为空");
        }
        if (vulnerabilities instanceof java.util.Collection<Vulnerability> c && c.isEmpty()) {
            throw new IllegalArgumentException("漏洞目录不能为空");
        }
        if (assets instanceof java.util.Collection<Asset> c && c.isEmpty()) {
            throw new IllegalArgumentException("资产目录不能为空");
        }
        for (Vulnerability v : vulnerabilities) {
            if (this.vulnerabilities.put(v.vulnId(), v) != null) {
                throw new IllegalArgumentException("漏洞号重复: " + v.vulnId());
            }
        }
        for (Asset a : assets) {
            if (this.assets.put(a.assetId(), a) != null) {
                throw new IllegalArgumentException("资产标识重复: " + a.assetId());
            }
        }
    }

    /** 全部漏洞（按加载顺序，只读）。 */
    public java.util.Collection<Vulnerability> vulnerabilities() {
        return java.util.Collections.unmodifiableCollection(vulnerabilities.values());
    }

    /** 全部资产（按加载顺序，只读）。 */
    public java.util.Collection<Asset> assets() {
        return java.util.Collections.unmodifiableCollection(assets.values());
    }

    /** 按 id 查资产（不存在 ⇒ null）。 */
    public Asset asset(String assetId) {
        return assetId == null ? null : assets.get(assetId);
    }

    /** 按 id 查漏洞（不存在 ⇒ null）。 */
    public Vulnerability vulnerability(String vulnId) {
        return vulnId == null ? null : vulnerabilities.get(vulnId);
    }

    /** 漏洞数。 */
    public int vulnerabilityCount() {
        return vulnerabilities.size();
    }

    /** 资产数。 */
    public int assetCount() {
        return assets.size();
    }
}
