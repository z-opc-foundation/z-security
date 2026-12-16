package com.zifang.z.security.starter.config;

import com.baomidou.mybatisplus.extension.spring.MybatisSqlSessionFactoryBean;
import com.zifang.z.boot.datasource.starter.ModuleDataSourceTemplate;
import org.apache.ibatis.session.SqlSessionFactory;
import org.mybatis.spring.annotation.MapperScan;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.util.StringUtils;

import javax.sql.DataSource;

/**
 * 本域数据源装配（对齐 z-biz / z-trade 各域的写法）。
 *
 * <p>配置键名模式：{@code z.base.db.security.*}（{@code ModuleDataSourceTemplate} 的权威前缀常量在这），
 * 缺省回落到 {@code z.base.db.default.*}。
 *
 * <p>{@code @MapperScan} 把 {@code com.zifang.z.security.core.mapper} 下的 Mapper 绑到**本域**的
 * {@code sqlSessionFactorySecurity} 上 —— 只负责编排层自己的策略台账表（{@code z_security_policy}）。
 *
 * <p><b>审计表不归本域工厂</b>：{@code z_audit_event} 的 Mapper 绑定与数据源工厂由
 * z-security-audit 自己的 {@code AuditModuleDataSource} 提供（配置键
 * {@code z.base.db.security-audit.*}）—— 引入四引擎 {@code -web} 后各模块各用自己的
 * sqlSessionFactory，编排层不再代管审计域数据源。同进程部署时同库（{@code oc}）、
 * 同表（{@code z_audit_event}），审计事件仍由同一个 {@code AuditService} 落库，单写者口径不变。
 *
 * <p>开发 / 测试口径：显式给 {@code z.base.db.security.url}（JDBC URL）时走**直连模式**，
 * 不套 MySQL 键名模式 —— 本仓验收项（DDL 幂等、接口可路由）就靠它跑在本地 H2 上，
 * **不连生产 RDS**。生产口径仍然是 {@code z.base.db.security.*} 键名模式。
 *
 * @author zifang
 */
@Configuration
@MapperScan(
        basePackages = "com.zifang.z.security.core.mapper",
        sqlSessionFactoryRef = "sqlSessionFactorySecurity"
)
public class SecurityModuleDataSource extends ModuleDataSourceTemplate {

    /**
     * 本域数据源。
     *
     * @param env 环境
     * @return 数据源
     */
    @Bean(name = "dataSourceSecurity")
    public DataSource dataSourceSecurity(Environment env) {
        String url = env.getProperty("z.base.db.security.url");
        if (StringUtils.hasText(url)) {
            return buildDirectDataSource(env, "z.base.db.security", url.trim());
        }
        return buildDataSource(env, "security");
    }

    /**
     * 本域 sqlSessionFactory（绑本域数据源）。
     *
     * @param dataSource 本域数据源
     * @return sqlSessionFactory
     * @throws Exception 构建失败
     */
    @Bean(name = "sqlSessionFactorySecurity")
    public SqlSessionFactory sqlSessionFactorySecurity(
            @Qualifier("dataSourceSecurity") DataSource dataSource) throws Exception {
        MybatisSqlSessionFactoryBean factoryBean = new MybatisSqlSessionFactoryBean();
        factoryBean.setDataSource(dataSource);
        factoryBean.setMapperLocations(new org.springframework.core.io.support.PathMatchingResourcePatternResolver()
                .getResources("classpath*:mapper/**/*.xml"));
        return factoryBean.getObject();
    }

    /**
     * 直连模式数据源：显式 JDBC URL（开发 / 测试用；生产走 {@code z.base.db.security.*} 键名模式）。
     *
     * @param env    环境
     * @param prefix 配置键前缀
     * @param url    JDBC URL
     * @return 数据源
     */
    static DataSource buildDirectDataSource(Environment env, String prefix, String url) {
        com.alibaba.druid.pool.DruidDataSource dataSource = new com.alibaba.druid.pool.DruidDataSource();
        dataSource.setUrl(url);
        String username = env.getProperty(prefix + ".username");
        if (StringUtils.hasText(username)) {
            dataSource.setUsername(username.trim());
        }
        String password = env.getProperty(prefix + ".password");
        if (password != null) {
            dataSource.setPassword(password);
        }
        String driverClassName = env.getProperty(prefix + ".driver-class-name");
        if (StringUtils.hasText(driverClassName)) {
            dataSource.setDriverClassName(driverClassName.trim());
        }
        return dataSource;
    }
}
