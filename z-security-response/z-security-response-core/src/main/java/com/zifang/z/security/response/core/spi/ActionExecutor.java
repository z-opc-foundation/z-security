package com.zifang.z.security.response.core.spi;

import com.zifang.z.security.response.core.domain.ResponseAction;

/**
 * 动作执行 SPI —— 「具体怎么执行」的那一层。
 *
 * <p>抽出来有三个好处：
 * <ol>
 *   <li>特权动作（断网、封禁）可由宿主用自己的通道实现，本仓不硬凑；</li>
 *   <li>测试可喂替身，不真的杀进程、不真的动文件；</li>
 *   <li>执行策略（审计、限流、幂等）可叠加而不改剧本。</li>
 * </ol>
 */
public interface ActionExecutor {

    /**
     * 执行一个动作。
     *
     * @param action 动作
     * @return 执行结果
     */
    com.zifang.z.security.response.core.domain.ActionResult execute(ResponseAction action);

    /** 执行器名字（写进结果说明，便于溯源）。 */
    String name();
}
