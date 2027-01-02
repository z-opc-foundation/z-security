package com.zifang.z.security.response.core.engine;

import com.zifang.z.security.response.core.domain.ActionResult;
import com.zifang.z.security.response.core.impl.LocalActionExecutor;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/**
 * 回滚服务 —— 把可撤销动作撤回去。
 *
 * <p>回滚令牌 = 动作作用对象的原始路径。隔离动作撤销时把文件从隔离区搬回原位。
 * 只有拿到令牌的才可撤销 ⇒ 撤销权与执行权分离，误操作有兜底。
 */
public final class UndoService {

    private final Map<String, Path> undoTokens = new LinkedHashMap<>();
    private final LocalActionExecutor executor;

    public UndoService(LocalActionExecutor executor) {
        this.executor = executor;
    }

    /**
     * 登记一次可撤销的结果。
     *
     * @param result 执行结果
     */
    public void register(ActionResult result) {
        if (result.reversible()) {
            undoTokens.put(result.undoToken(), Path.of(result.target()));
        }
    }

    /**
     * 回滚一个令牌。
     *
     * @param token 回滚令牌
     * @return 回滚结果说明；令牌不存在或文件已不在隔离区则给出失败原因
     */
    public Optional<String> undo(String token) {
        Path original = undoTokens.remove(token);
        if (original == null) {
            return Optional.of("回滚失败：令牌不存在或已被使用");
        }
        Path source = findQuarantined(original);
        if (source == null) {
            return Optional.of("回滚失败：隔离区里找不到对应文件");
        }
        try {
            Files.createDirectories(original.getParent());
            Files.move(source, original, StandardCopyOption.REPLACE_EXISTING);
            return Optional.empty();
        } catch (IOException e) {
            return Optional.of("回滚失败：" + e.getMessage());
        }
    }

    /** 当前可回滚的令牌。 */
    public Map<String, Path> undoTokens() {
        return Map.copyOf(undoTokens);
    }

    private Path findQuarantined(Path original) {
        Path dir = executor.quarantineDir();
        if (!Files.isDirectory(dir)) {
            return null;
        }
        String prefix = original.getFileName().toString() + ".";
        try (java.util.stream.Stream<Path> files = Files.list(dir)) {
            return files.filter(path -> path.getFileName().toString().startsWith(prefix))
                    .findFirst()
                    .orElse(null);
        } catch (IOException e) {
            return null;
        }
    }
}
