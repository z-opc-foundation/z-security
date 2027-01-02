package com.zifang.z.security.secret.core.engine;

import com.zifang.z.security.secret.core.domain.SecretRule;

import java.io.InputStream;
import java.util.List;
import java.util.Optional;

/**
 * 规则目录 —— 内置凭据检测规则集（只读）。
 */
public final class RuleCatalog {

    private final List<SecretRule> rules;

    /**
     * @param rules 规则列表
     */
    public RuleCatalog(List<SecretRule> rules) {
        if (rules == null) {
            throw new IllegalArgumentException("rules 不能为空");
        }
        this.rules = List.copyOf(rules);
    }

    /** 内置规则库（{@code secret/rules/secret-rules.yaml}）。 */
    public static RuleCatalog builtin() {
        return new RuleCatalog(RuleCatalogLoader.builtin());
    }

    /** 从 YAML 输入流构造。 */
    public static RuleCatalog fromYaml(InputStream in) {
        return new RuleCatalog(RuleCatalogLoader.fromYaml(in));
    }

    /** 全部规则（含禁用的）。 */
    public List<SecretRule> list() {
        return rules;
    }

    /** 仅启用的规则。 */
    public List<SecretRule> enabled() {
        return rules.stream().filter(SecretRule::enabled).toList();
    }

    /** 按 ID 查规则。 */
    public Optional<SecretRule> find(String ruleId) {
        if (ruleId == null) {
            return Optional.empty();
        }
        return rules.stream().filter(r -> r.ruleId().equals(ruleId)).findFirst();
    }

    /** 规则数。 */
    public int size() {
        return rules.size();
    }
}
