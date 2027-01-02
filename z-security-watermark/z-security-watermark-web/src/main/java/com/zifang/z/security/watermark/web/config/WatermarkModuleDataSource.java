package com.zifang.z.security.watermark.web.config;

import com.baomidou.mybatisplus.extension.spring.MybatisSqlSessionFactoryBean;
import com.zifang.z.boot.datasource.starter.ModuleDataSourceTemplate;
import org.apache.ibatis.session.SqlSessionFactory;
import org.mybatis.spring.annotation.MapperScan;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

import javax.sql.DataSource;

/**
 * 本域数据源装配（对齐 z-biz / z-trade 各域的写法）。
 *
 * <p>配置键名模式：{@code z.base.db.security-watermark.*}（{@code ModuleDataSourceTemplate} 的权威前缀常量在这），
 * 缺省回落到 {@code z.base.db.default.*}。
 *
 * <p>{@code @MapperScan} 把 {@code com.zifang.z.security.watermark.core.mapper} 下的 Mapper 绑到**本域**的
 * {@code sqlSessionFactoryWatermark} 上 —— 不跟别域共用 sqlSessionFactory，避免跨域 Mapper 互相污染。
 *
 * <p>开发 / 测试口径：显式给 {@code z.base.db.security-watermark.url}（或 {@code z.base.db.security-watermark.jdbc-url}，JDBC URL）时由模板走**直连模式**
 * （原样用该 URL，不拼 MySQL 串；驱动/校验语句/连接池参数与 MySQL 模式共用），
 * 不套 MySQL 键名模式 —— 本仓验收项（DDL 幂等、接口可路由）就靠它跑在本地 H2 上，
 * **不连生产 RDS**。生产口径仍然是 {@code z.base.db.security-watermark.*} 键名模式。
 *
 * @author zifang
 */
@Configuration
@MapperScan(
        basePackages = "com.zifang.z.security.watermark.core.mapper",
        sqlSessionFactoryRef = "sqlSessionFactoryWatermark"
)
public class WatermarkModuleDataSource extends ModuleDataSourceTemplate {

    /**
     * 本域数据源。
     *
     * @param env 环境
     * @return 数据源
     */
    @Bean(name = "dataSourceWatermark")
    public DataSource dataSourceWatermark(Environment env) {
        return buildDataSource(env, "security-watermark");
    }

    /**
     * 本域 sqlSessionFactory（绑本域数据源）。
     *
     * @param dataSource 本域数据源
     * @return sqlSessionFactory
     * @throws Exception 构建失败
     */
    @Bean(name = "sqlSessionFactoryWatermark")
    public SqlSessionFactory sqlSessionFactoryWatermark(
            @Qualifier("dataSourceWatermark") DataSource dataSource) throws Exception {
        MybatisSqlSessionFactoryBean factoryBean = new MybatisSqlSessionFactoryBean();
        factoryBean.setDataSource(dataSource);
        factoryBean.setMapperLocations(new org.springframework.core.io.support.PathMatchingResourcePatternResolver()
                .getResources("classpath*:mapper/**/*.xml"));
        return factoryBean.getObject();
    }

}
