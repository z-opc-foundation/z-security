package com.zifang.z.security.cloud.core.domain;

import java.util.List;
import com.zifang.util.core.lang.StringUtil;

/**
 * IAM 策略声明（快照里的静态文本，不联网拉取）。
 *
 * @param name      策略名（缺省 policy-N）
 * @param actions   动作列表（如 "*:*"、"s3:*"、"s3:GetObject"；空白/非字符串由解析器拒绝）
 * @param resources 资源列表（如 "*" 或 ARN 模式；缺省为空列表）
 */
public record IamPolicy(String name, List<String> actions, List<String> resources) {

    public IamPolicy {
        name = name == null || name.isBlank() ? "unnamed-policy" : name;
        actions = actions == null ? List.of() : List.copyOf(actions);
        resources = resources == null ? List.of() : List.copyOf(resources);
    }

    /** 是否声明了 Resource:"*"。 */
    public boolean wildcardResource() {
        return resources.stream().anyMatch(r -> "*".equals(StringUtil.trim(r)));
    }
}
