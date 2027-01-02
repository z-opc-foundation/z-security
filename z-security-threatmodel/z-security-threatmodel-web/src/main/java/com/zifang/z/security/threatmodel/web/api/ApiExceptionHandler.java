package com.zifang.z.security.threatmodel.web.api;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 管控面统一错误体：非法输入返回 400 + {@code {error}}，不抛 500 堆栈。
 *
 * @author zifang
 */
@RestControllerAdvice(assignableTypes = ThreatmodelApiController.class)
public class ApiExceptionHandler {

    /** 业务参数校验失败（DFD 字段缺失 / 非法枚举值等）。 */
    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, Object>> handleIllegalArgument(IllegalArgumentException e) {
        return badRequest(e.getMessage() == null ? "请求参数不合法" : e.getMessage());
    }

    /** 请求体不是合法 JSON / 无法反序列化。 */
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, Object>> handleUnreadable(HttpMessageNotReadableException e) {
        return badRequest("请求体不是合法 JSON：" + rootMessage(e));
    }

    private static ResponseEntity<Map<String, Object>> badRequest(String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", 400);
        body.put("error", message);
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(body);
    }

    private static String rootMessage(Throwable t) {
        Throwable cur = t;
        while (cur.getCause() != null && cur.getCause() != cur) {
            cur = cur.getCause();
        }
        String msg = cur.getMessage();
        if (msg == null || msg.isBlank()) {
            return t.getMessage() == null ? "无法解析" : t.getMessage();
        }
        int nl = msg.indexOf('\n');
        return nl > 0 ? msg.substring(0, nl) : msg;
    }
}
