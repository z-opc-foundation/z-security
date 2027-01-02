package com.zifang.z.security.response.web.support;

import com.zifang.z.security.response.core.domain.ActionResult;
import com.zifang.z.security.response.core.domain.ActionStatus;
import com.zifang.z.security.response.core.domain.ResponseAction;
import com.zifang.z.security.response.core.domain.ResponseActionType;
import com.zifang.z.security.response.core.impl.LocalActionExecutor;
import com.zifang.z.security.response.core.spi.ActionExecutor;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * 管控面只读动作执行器 —— 给 web 管控面用的**无破坏**执行器。
 *
 * <p>为什么需要它：核心 {@link LocalActionExecutor} 会真的 {@code kill -TERM} 进程、真的把文件移进隔离区；
 * 管控面端点接受外部输入（剧本号 / 自定义动作列表），不能让一次 HTTP 请求改动本机状态。
 * 因此本执行器只做**只读**动作：
 * <ul>
 *   <li>{@code COLLECT_EVIDENCE}：仅允许对**临时目录**（{@code java.io.tmpdir}、{@code /tmp}）内的普通文件，
 *       委托核心 {@link LocalActionExecutor} 真实计算 SHA-256；</li>
 *   <li>其余类型（KILL_PROCESS / QUARANTINE_FILE / DISABLE_SERVICE / BLOCK_ADDRESS / ISOLATE_DEVICE / NOTIFY）：
 *       一律 {@code NOT_SUPPORTED} 并说明「管控面只读模式不执行破坏性动作」——不假装成功，也不真动手。</li>
 * </ul>
 *
 * <p>审批闸门仍由核心引擎（{@code requireApproval}）在调用本执行器之前判定：需审批而未获批的步骤
 * 不会被走到这里，仍判 {@code PENDING_APPROVAL}。
 *
 * @author zifang
 */
public final class ReadOnlyActionExecutor implements ActionExecutor {

    private final LocalActionExecutor delegate;
    private final List<Path> allowedRoots;

    public ReadOnlyActionExecutor() {
        this(new LocalActionExecutor());
    }

    public ReadOnlyActionExecutor(LocalActionExecutor delegate) {
        this.delegate = delegate;
        List<Path> roots = new ArrayList<>();
        addRoot(roots, System.getProperty("java.io.tmpdir"));
        addRoot(roots, "/tmp");
        this.allowedRoots = List.copyOf(roots);
    }

    @Override
    public String name() {
        return "web-readonly";
    }

    @Override
    public ActionResult execute(ResponseAction action) {
        if (action.type() == ResponseActionType.COLLECT_EVIDENCE) {
            if (!isReadableTempFile(action.target())) {
                return new ActionResult(action.id(), action.type(), action.target(), ActionStatus.NOT_SUPPORTED,
                        "管控面只读模式：证据采集仅允许临时目录内的普通文件（目标不可读或不在临时目录）",
                        Instant.now(), null);
            }
            // 委托核心执行器真正算 SHA-256（纯读取，不改文件）
            return delegate.execute(action);
        }
        return new ActionResult(action.id(), action.type(), action.target(), ActionStatus.NOT_SUPPORTED,
                "管控面只读模式不执行破坏性动作（" + action.type().label() + "），请交宿主通道或人工处置",
                Instant.now(), null);
    }

    /** 允许的临时根目录（真实路径，供文档与排障查看）。 */
    public List<Path> allowedRoots() {
        return allowedRoots;
    }

    private boolean isReadableTempFile(String target) {
        try {
            Path path = Path.of(target);
            if (!Files.isRegularFile(path) || !Files.isReadable(path)) {
                return false;
            }
            Path real = path.toRealPath();
            for (Path root : allowedRoots) {
                if (real.startsWith(root)) {
                    return true;
                }
            }
            return false;
        } catch (InvalidPathException | IOException e) {
            return false;
        }
    }

    private static void addRoot(List<Path> roots, String raw) {
        if (raw == null || raw.isBlank()) {
            return;
        }
        try {
            Path path = Path.of(raw);
            if (Files.isDirectory(path)) {
                Path real = path.toRealPath();
                if (!roots.contains(real)) {
                    roots.add(real);
                }
            }
        } catch (InvalidPathException | IOException ignored) {
            // 根目录不可用就跳过：只会让允许面更窄，不会更宽
        }
    }
}
