package com.zifang.z.security.network.core.engine;

import com.zifang.z.security.network.core.domain.NetworkSample;
import com.zifang.z.security.network.core.domain.Ruleset;
import com.zifang.z.security.network.core.domain.SegmentationPolicy;

import java.io.InputStream;
import java.util.LinkedHashMap;
import java.util.Map;

/** 内置样例装载器（resources/network/samples/*.yaml）。 */
public class NetworkSampleLoader {

    public static final String ZONES_RESOURCE = "network/samples/zones.yaml";
    public static final String RULES_RESOURCE = "network/samples/firewall-rules.yaml";
    public static final String SEGMENTATION_RESOURCE = "network/samples/segmentation.yaml";

    public Map<String, Object> zonesMap() {
        return read(ZONES_RESOURCE);
    }

    public Map<String, Object> rulesMap() {
        return read(RULES_RESOURCE);
    }

    public Map<String, Object> segmentationMap() {
        return read(SEGMENTATION_RESOURCE);
    }

    public NetworkSample load() {
        Map<String, Object> zones = zonesMap();
        Map<String, Object> rules = rulesMap();
        Map<String, Object> merged = new LinkedHashMap<>(rules);
        merged.put("zones", zones.get("zones"));
        Ruleset ruleset = NetworkSpecParser.parseRuleset(merged);
        SegmentationPolicy segmentation = NetworkSpecParser.parseSegmentation(segmentationMap());
        return new NetworkSample(ruleset, segmentation);
    }

    private Map<String, Object> read(String resource) {
        try (InputStream in = Thread.currentThread().getContextClassLoader().getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalStateException("找不到内置样例资源：" + resource);
            }
            return NetworkSpecParser.loadYaml(in);
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("读取内置样例失败：" + resource, e);
        }
    }
}
