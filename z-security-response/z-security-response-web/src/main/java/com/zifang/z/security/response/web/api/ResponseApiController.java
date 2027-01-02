package com.zifang.z.security.response.web.api;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.response.core.domain.ActionResult;
import com.zifang.z.security.response.core.domain.ActionStatus;
import com.zifang.z.security.response.core.domain.Playbook;
import com.zifang.z.security.response.core.domain.ResponseAction;
import com.zifang.z.security.response.core.domain.ResponseActionType;
import com.zifang.z.security.response.core.engine.ResponseEngine;
import com.zifang.z.security.response.core.rule.PlaybookLoader;
import com.zifang.z.security.response.core.spi.ApprovalGate;
import com.zifang.z.security.response.web.support.ReadOnlyActionExecutor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 响应处置管控面端点。
 *
 * <p><b>路由前缀</b>：{@code /api/response/**}。
 *
 * <p><b>只读模式</b>：stater 装配的 {@code ResponseEngine} 绑定的是核心 {@code LocalActionExecutor}
 * （会真的杀进程 / 移文件），管控面端点接受外部输入，因此这里用 starter 装配的 {@link ApprovalGate}
 * 与核心 {@link ResponseEngine} + {@link ReadOnlyActionExecutor} 组成只读引擎：
 * 需审批动作仍由引擎判 {@code PENDING_APPROVAL}，证据采集仅限临时目录内文件（真实算 SHA-256），
 * 其余动作判 {@code NOT_SUPPORTED} —— 一次 HTTP 请求绝不改动本机状态。
 *
 * @author zifang
 */
@RestController
@RequestMapping("/api/response")
public class ResponseApiController {

    private final ApprovalGate approvalGate;
    private final ResponseEngine readOnlyEngine;
    private final List<Playbook> playbooks;
    private final ObjectMapper objectMapper;

    public ResponseApiController(ApprovalGate approvalGate, ObjectMapper objectMapper) {
        this.approvalGate = approvalGate;
        this.readOnlyEngine = new ResponseEngine(new ReadOnlyActionExecutor(), approvalGate);
        this.playbooks = PlaybookLoader.loadBuiltin();
        this.objectMapper = objectMapper;
    }

    /** 健康检查。 */
    @GetMapping("/health")
    public Map<String, Object> health() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", "UP");
        body.put("module", "z-security-response");
        return body;
    }

    /** 已装载的处置剧本列表。 */
    @GetMapping("/playbooks")
    public Map<String, Object> playbooks() {
        List<Map<String, Object>> views = new ArrayList<>();
        for (Playbook playbook : playbooks) {
            views.add(toPlaybookView(playbook));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", true);
        body.put("module", "z-security-response");
        body.put("mode", "read-only");
        body.put("count", views.size());
        body.put("playbooks", views);
        return body;
    }

    /**
     * 执行一个剧本或一组自定义动作（只读模式）。
     *
     * <p>请求体：{@code {"playbookId":"PB-..."}} 或 {@code {"steps":[{id,type,target,parameters,requireApproval,reversible}]}}。
     *
     * @param body 请求体 JSON
     * @return 每步 ActionResult 与状态汇总
     */
    @PostMapping("/execute")
    public ResponseEntity<Map<String, Object>> execute(@RequestBody(required = false) String body) {
        if (body == null || body.isBlank()) {
            return badRequest("请求体不能为空，需包含 playbookId 或 steps");
        }
        JsonNode root;
        try {
            root = objectMapper.readTree(body);
        } catch (JsonProcessingException e) {
            return badRequest("请求 JSON 解析失败: " + e.getOriginalMessage());
        }
        if (root == null || !root.isObject()) {
            return badRequest("请求体必须是 JSON 对象");
        }

        Playbook playbook;
        String playbookId;
        JsonNode playbookIdNode = root.get("playbookId");
        JsonNode stepsNode = root.get("steps");
        if (playbookIdNode != null && !playbookIdNode.isNull() && !playbookIdNode.asText().isBlank()) {
            playbookId = playbookIdNode.asText().trim();
            playbook = playbooks.stream().filter(p -> p.id().equals(playbookId)).findFirst().orElse(null);
            if (playbook == null) {
                return badRequest("未知剧本: " + playbookId);
            }
        } else if (stepsNode != null && stepsNode.isArray() && !stepsNode.isEmpty()) {
            List<ResponseAction> steps = new ArrayList<>();
            for (int i = 0; i < stepsNode.size(); i++) {
                try {
                    steps.add(parseAction(stepsNode.get(i)));
                } catch (IllegalArgumentException e) {
                    return badRequest("第 " + i + " 个动作非法: " + e.getMessage());
                }
            }
            playbookId = "CUSTOM";
            playbook = new Playbook("CUSTOM", "自定义动作列表", "管控面直接提交的动作序列（只读模式）", steps, List.of());
        } else {
            return badRequest("请求体需包含 playbookId 或非空 steps 数组");
        }

        List<ActionResult> results = readOnlyEngine.execute(playbook);

        Map<String, Integer> summary = new LinkedHashMap<>();
        for (ActionStatus status : ActionStatus.values()) {
            summary.put(status.name(), 0);
        }
        List<Map<String, Object>> resultViews = new ArrayList<>();
        for (ActionResult result : results) {
            summary.merge(result.status().name(), 1, Integer::sum);
            resultViews.add(toResultView(result));
        }

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("ok", true);
        response.put("module", "z-security-response");
        response.put("mode", "read-only");
        response.put("playbookId", playbookId);
        response.put("title", playbook.title());
        response.put("stepCount", results.size());
        response.put("summary", summary);
        response.put("results", resultViews);
        return ResponseEntity.ok(response);
    }

    private static Map<String, Object> toPlaybookView(Playbook playbook) {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("id", playbook.id());
        view.put("title", playbook.title());
        view.put("description", playbook.description());
        List<Map<String, Object>> steps = new ArrayList<>();
        for (ResponseAction step : playbook.steps()) {
            Map<String, Object> s = new LinkedHashMap<>();
            s.put("id", step.id());
            s.put("type", step.type().name());
            s.put("typeLabel", step.type().label());
            s.put("target", step.target());
            s.put("parameters", step.parameters());
            s.put("requireApproval", step.requireApproval());
            s.put("reversible", step.reversible());
            s.put("privileged", step.type().privileged());
            steps.add(s);
        }
        view.put("steps", steps);
        view.put("references", playbook.references());
        return view;
    }

    private static Map<String, Object> toResultView(ActionResult result) {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("actionId", result.actionId());
        view.put("type", result.type().name());
        view.put("typeLabel", result.type().label());
        view.put("target", result.target());
        view.put("status", result.status().name());
        view.put("message", result.message());
        view.put("executedAt", result.executedAt());
        view.put("undoToken", result.undoToken());
        view.put("reversible", result.reversible());
        return view;
    }

    private static ResponseAction parseAction(JsonNode node) {
        if (node == null || !node.isObject()) {
            throw new IllegalArgumentException("动作必须是 JSON 对象");
        }
        String id = requiredText(node, "id");
        String rawType = requiredText(node, "type").toUpperCase(Locale.ROOT);
        ResponseActionType type;
        try {
            type = ResponseActionType.valueOf(rawType);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("动作类型非法: " + rawType);
        }
        String target = requiredText(node, "target");
        Map<String, String> parameters = new LinkedHashMap<>();
        JsonNode paramsNode = node.get("parameters");
        if (paramsNode != null && !paramsNode.isNull()) {
            if (!paramsNode.isObject()) {
                throw new IllegalArgumentException("parameters 必须是 JSON 对象");
            }
            Iterator<Map.Entry<String, JsonNode>> fields = paramsNode.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> entry = fields.next();
                JsonNode value = entry.getValue();
                parameters.put(entry.getKey(), value == null || value.isNull() ? "" : value.asText());
            }
        }
        boolean requireApproval = booleanValue(node, "requireApproval", false);
        boolean reversible = booleanValue(node, "reversible", false);
        return new ResponseAction(id, type, target, parameters, requireApproval, reversible);
    }

    private static boolean booleanValue(JsonNode node, String field, boolean defaultValue) {
        JsonNode value = node.get(field);
        if (value == null || value.isNull()) {
            return defaultValue;
        }
        if (value.isBoolean()) {
            return value.asBoolean();
        }
        return Boolean.parseBoolean(value.asText());
    }

    private static String requiredText(JsonNode node, String field) {
        JsonNode value = node.get(field);
        if (value == null || value.isNull() || value.isContainerNode() || value.asText().isBlank()) {
            throw new IllegalArgumentException("缺少必填字段: " + field);
        }
        return value.asText().trim();
    }

    private static ResponseEntity<Map<String, Object>> badRequest(String message) {
        Map<String, Object> error = new LinkedHashMap<>();
        error.put("ok", false);
        error.put("error", message);
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(error);
    }
}
