package com.zifang.z.security.response.core.engine;

import com.zifang.z.security.response.core.domain.ActionResult;
import com.zifang.z.security.response.core.domain.ActionStatus;
import com.zifang.z.security.response.core.domain.Playbook;
import com.zifang.z.security.response.core.domain.ResponseAction;
import com.zifang.z.security.response.core.spi.ActionExecutor;
import com.zifang.z.security.response.core.spi.ApprovalGate;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * 处置引擎 —— 按序执行剧本，遇审批则挂起。
 *
 * <p>三条纪律：
 * <ol>
 *   <li><b>顺序不跳</b>：剧本就是「先取证、再隔离、最后封禁」的顺序表达，引擎按序走；</li>
 *   <li><b>未审批不执行</b>：需要审批的动作判 {@code PENDING_APPROVAL}，**不代批**；</li>
 *   <li><b>单步失败不吞后续</b>：一步失败只记失败，后续步骤继续（取证失败不该挡住隔离）。</li>
 * </ol>
 */
public final class ResponseEngine {

    private final ActionExecutor executor;
    private final ApprovalGate approvalGate;

    public ResponseEngine(ActionExecutor executor) {
        this(executor, ApprovalGate.DENY_ALL);
    }

    public ResponseEngine(ActionExecutor executor, ApprovalGate approvalGate) {
        this.executor = executor;
        this.approvalGate = approvalGate;
    }

    /**
     * 执行一个剧本。
     *
     * @param playbook 剧本
     * @return 每步的结果（按序）
     */
    public List<ActionResult> execute(Playbook playbook) {
        List<ActionResult> results = new ArrayList<>();
        for (ResponseAction action : playbook.steps()) {
            if (action.requireApproval() && !approvalGate.isApproved(action.id(), action.target())) {
                results.add(new ActionResult(action.id(), action.type(), action.target(),
                        ActionStatus.PENDING_APPROVAL, "等待人工审批", Instant.now(), null));
                continue;
            }
            try {
                results.add(executor.execute(action));
            } catch (RuntimeException e) {
                results.add(new ActionResult(action.id(), action.type(), action.target(),
                        ActionStatus.FAILED, "执行异常：" + e.getMessage(), Instant.now(), null));
            }
        }
        return results;
    }
}
