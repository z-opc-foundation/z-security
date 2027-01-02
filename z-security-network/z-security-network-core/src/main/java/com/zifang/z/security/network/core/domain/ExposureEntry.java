package com.zifang.z.security.network.core.domain;

import java.util.LinkedHashMap;
import java.util.Map;

/** 暴露面条目（由规则推断，inferred 恒为 true —— 不代表实测可达）。 */
public record ExposureEntry(String ruleId, String fromZone, String toZone, String protocol,
                            String portLabel, String sensitivity, boolean inferred) {

    public Map<String, Object> toView() {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("ruleId", ruleId);
        view.put("fromZone", fromZone);
        view.put("toZone", toZone);
        view.put("protocol", protocol);
        view.put("portLabel", portLabel);
        view.put("sensitivity", sensitivity);
        view.put("inferred", inferred);
        return view;
    }
}
