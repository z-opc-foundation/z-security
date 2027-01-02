package com.zifang.z.security.response.web.api;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 管控面统一错误体：请求体不可读 / 参数非法等一律 400 + {@code {ok:false, error:"..."}}，
 * 不把 500 堆栈甩给调用方。
 *
 * @author zifang
 */
@RestControllerAdvice
public class ApiExceptionHandler {

    /** 请求体不可读（Content-Type 不支持 / 空体等）。 */
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, Object>> handleUnreadable(HttpMessageNotReadableException e) {
        return badRequest("请求体不可读: " + e.getMostSpecificCause().getMessage());
    }

    /** 参数/字段非法（领域校验异常）。 */
    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, Object>> handleIllegalArgument(IllegalArgumentException e) {
        return badRequest(e.getMessage() == null ? "参数非法" : e.getMessage());
    }

    private static ResponseEntity<Map<String, Object>> badRequest(String message) {
        Map<String, Object> error = new LinkedHashMap<>();
        error.put("ok", false);
        error.put("error", message);
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(error);
    }
}
