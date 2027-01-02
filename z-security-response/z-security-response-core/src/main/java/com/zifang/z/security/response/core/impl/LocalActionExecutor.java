package com.zifang.z.security.response.core.impl;

import com.zifang.z.security.response.core.domain.ActionResult;
import com.zifang.z.security.response.core.domain.ActionStatus;
import com.zifang.z.security.response.core.domain.ResponseAction;
import com.zifang.z.security.response.core.spi.ActionExecutor;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;

/**
 * 本机动作执行器 —— 只做**无特权**动作，做不了的明说做不了。
 *
 * <p>能做的：终止进程（按 pid）、隔离文件（移动到隔离区，可撤销）、采集证据（算 SHA-256）。
 * 做不了的（断网、封禁地址、停服务、通知）：返回 {@code NOT_SUPPORTED} 并说明原因——
 * **不假装执行过**。假成功会让编排层以为设备已隔离，是最危险的一种谎报。
 */
public final class LocalActionExecutor implements ActionExecutor {

    private final Path quarantineDir;

    public LocalActionExecutor() {
        this(Path.of(System.getProperty("user.home", "."), ".z-security-quarantine"));
    }

    public LocalActionExecutor(Path quarantineDir) {
        this.quarantineDir = quarantineDir;
    }

    @Override
    public String name() {
        return "local";
    }

    @Override
    public ActionResult execute(ResponseAction action) {
        return switch (action.type()) {
            case KILL_PROCESS -> killProcess(action);
            case QUARANTINE_FILE -> quarantineFile(action);
            case COLLECT_EVIDENCE -> collectEvidence(action);
            default -> new ActionResult(action.id(), action.type(), action.target(), ActionStatus.NOT_SUPPORTED,
                    "该动作需要特权或宿主通道（" + action.type().label() + "），本仓不执行",
                    Instant.now(), null);
        };
    }

    private ActionResult killProcess(ResponseAction action) {
        String pid = action.target();
        if (!pid.chars().allMatch(Character::isDigit)) {
            return new ActionResult(action.id(), action.type(), pid, ActionStatus.FAILED,
                    "pid 非法：" + pid, Instant.now(), null);
        }
        try {
            Process process = new ProcessBuilder("kill", "-TERM", pid).start();
            boolean finished = process.waitFor(10, java.util.concurrent.TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                return new ActionResult(action.id(), action.type(), pid, ActionStatus.FAILED,
                        "终止超时", Instant.now(), null);
            }
            int exit = process.exitValue();
            return new ActionResult(action.id(), action.type(), pid,
                    exit == 0 ? ActionStatus.SUCCESS : ActionStatus.FAILED,
                    exit == 0 ? "已发送终止信号" : "终止失败，退出码 " + exit,
                    Instant.now(), null);
        } catch (IOException e) {
            return new ActionResult(action.id(), action.type(), pid, ActionStatus.FAILED,
                    "终止失败：" + e.getMessage(), Instant.now(), null);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new ActionResult(action.id(), action.type(), pid, ActionStatus.FAILED,
                    "终止被中断", Instant.now(), null);
        }
    }

    private ActionResult quarantineFile(ResponseAction action) {
        Path source = Path.of(action.target());
        if (!Files.exists(source)) {
            return new ActionResult(action.id(), action.type(), action.target(), ActionStatus.FAILED,
                    "文件不存在：" + action.target(), Instant.now(), null);
        }
        try {
            Files.createDirectories(quarantineDir);
            Path target = quarantineDir.resolve(source.getFileName().toString() + "." + System.currentTimeMillis());
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
            return new ActionResult(action.id(), action.type(), action.target(), ActionStatus.SUCCESS,
                    "已隔离到 " + target, Instant.now(), action.target());
        } catch (IOException e) {
            return new ActionResult(action.id(), action.type(), action.target(), ActionStatus.FAILED,
                    "隔离失败：" + e.getMessage(), Instant.now(), null);
        }
    }

    private ActionResult collectEvidence(ResponseAction action) {
        Path source = Path.of(action.target());
        try (InputStream in = Files.newInputStream(source)) {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) > 0) {
                digest.update(buffer, 0, read);
            }
            return new ActionResult(action.id(), action.type(), action.target(), ActionStatus.SUCCESS,
                    "sha256=" + HexFormat.of().formatHex(digest.digest()), Instant.now(), null);
        } catch (IOException | NoSuchAlgorithmException e) {
            return new ActionResult(action.id(), action.type(), action.target(), ActionStatus.FAILED,
                    "证据采集失败：" + e.getMessage(), Instant.now(), null);
        }
    }

    /** 隔离区目录（供回滚服务定位）。 */
    public Path quarantineDir() {
        return quarantineDir;
    }
}
