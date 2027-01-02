package com.zifang.z.security.threatintel.core.engine;

import com.zifang.z.security.threatintel.core.domain.Ioc;
import com.zifang.z.security.threatintel.core.domain.IocType;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 内存指标库 —— 默认实现。
 *
 * <p>同一 (类型, 值) 重复登记时**保留可信度更高**的那条：情报更新时低可信度不该覆盖高可信度。
 */
public final class InMemoryIocLibrary implements IocLibrary {

    private final Map<String, Ioc> entries = new ConcurrentHashMap<>();

    @Override
    public void add(Ioc ioc) {
        if (ioc == null) {
            return;
        }
        entries.merge(key(ioc.type(), ioc.value()), ioc,
                (existing, incoming) -> incoming.confidence() >= existing.confidence() ? incoming : existing);
    }

    @Override
    public Optional<Ioc> find(IocType type, String value) {
        if (type == null || value == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(entries.get(key(type, value)));
    }

    @Override
    public List<Ioc> all() {
        return new ArrayList<>(entries.values());
    }

    @Override
    public int size() {
        return entries.size();
    }

    static String key(IocType type, String value) {
        return type.name() + "|" + value.toLowerCase(Locale.ROOT);
    }
}
