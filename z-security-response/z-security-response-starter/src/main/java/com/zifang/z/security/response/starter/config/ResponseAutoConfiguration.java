package com.zifang.z.security.response.starter.config;

import com.zifang.z.security.response.core.engine.ResponseEngine;
import com.zifang.z.security.response.core.engine.UndoService;
import com.zifang.z.security.response.core.impl.LocalActionExecutor;
import com.zifang.z.security.response.core.spi.ActionExecutor;
import com.zifang.z.security.response.core.spi.ApprovalGate;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/**
 * 自动装配 —— 宿主放 starter jar 就能跑剧本。
 *
 * <p>⚠️ 默认审批闸门是**恒不批准**（{@link ApprovalGate#DENY_ALL}）：
 * 需要审批的动作默认挂起，等宿主接自己的审批流再放行——默认安全。
 */
@AutoConfiguration
public class ResponseAutoConfiguration {

    /** 本机动作执行器。 */
    @Bean
    @ConditionalOnMissingBean
    public ActionExecutor responseActionExecutor() {
        return new LocalActionExecutor();
    }

    /** 审批闸门（默认恒不批准）。 */
    @Bean
    @ConditionalOnMissingBean
    public ApprovalGate responseApprovalGate() {
        return ApprovalGate.DENY_ALL;
    }

    /** 处置引擎。 */
    @Bean
    @ConditionalOnMissingBean
    public ResponseEngine responseEngine(ActionExecutor executor, ApprovalGate approvalGate) {
        return new ResponseEngine(executor, approvalGate);
    }

    /** 回滚服务。 */
    @Bean
    @ConditionalOnMissingBean
    public UndoService responseUndoService(LocalActionExecutor executor) {
        return new UndoService(executor);
    }
}
