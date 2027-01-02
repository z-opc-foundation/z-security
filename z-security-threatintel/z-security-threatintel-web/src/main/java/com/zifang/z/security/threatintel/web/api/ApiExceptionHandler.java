package com.zifang.z.security.threatintel.web.api;

import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.Map;

/**
 * 管控面异常收口：非法输入 → 400 + {"error": "..."}；其余异常 → 500 + 错误信息（不吐堆栈）。
 *
 * @author zifang
 */
@RestControllerAdvice
public class ApiExceptionHandler {

    /** JDK 内置日志（父链把 spring-boot-starter-logging 整树排除，日志实现由宿主提供）。 */
    private static final System.Logger LOG = System.getLogger(ApiExceptionHandler.class.getName());

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, Object>> handleBadRequest(IllegalArgumentException e) {
        return ResponseEntity.badRequest().body(Map.of("error", message(e)));
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, Object>> handleUnreadable(HttpMessageNotReadableException e) {
        return ResponseEntity.badRequest().body(Map.of("error", "请求体不可读: " + e.getMessage()));
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> handleUnexpected(Exception e) {
        LOG.log(System.Logger.Level.WARNING, "threatintel api 处理失败", e);
        return ResponseEntity.internalServerError().body(Map.of("error", message(e)));
    }

    private static String message(Exception e) {
        String message = e.getMessage();
        return message == null || message.isBlank() ? e.getClass().getSimpleName() : message;
    }
}
