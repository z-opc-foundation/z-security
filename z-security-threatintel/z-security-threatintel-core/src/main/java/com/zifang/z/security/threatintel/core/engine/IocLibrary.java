package com.zifang.z.security.threatintel.core.engine;

import com.zifang.z.security.threatintel.core.domain.Ioc;
import com.zifang.z.security.threatintel.core.domain.IocType;

import java.util.List;
import java.util.Optional;

/**
 * IOC 库 —— 指标的存放与检索。
 *
 * <p>宿主可换实现（内存 / 数据库 / MISP 同步），匹配与狩猎只依赖本接口。
 */
public interface IocLibrary {

    /**
     * 登记一条指标。
     *
     * @param ioc 指标
     */
    void add(Ioc ioc);

    /**
     * 按类型与精确值查。
     *
     * @param type  类型
     * @param value 值
     * @return 命中的指标
     */
    Optional<Ioc> find(IocType type, String value);

    /** 全部指标。 */
    List<Ioc> all();

    /** 指标条数。 */
    int size();
}
