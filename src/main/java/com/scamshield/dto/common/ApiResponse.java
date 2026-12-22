package com.scamshield.dto.common;

import java.time.Instant;
import java.util.Map;

public class ApiResponse<T> {
    private boolean success;
    private String code;
    private String message;
    private T data;
    private Map<String, String> fieldErrors;
    private Instant timestamp;

    public static <T> ApiResponse<T> ok(T data) {
        return ok("OK", data);
    }

    public static <T> ApiResponse<T> ok(String message, T data) {
        ApiResponse<T> r = new ApiResponse<>();
        r.success = true;
        r.code = "SUCCESS";
        r.message = message;
        r.data = data;
        r.timestamp = Instant.now();
        return r;
    }

    public static ApiResponse<Void> error(String code, String message, Map<String, String> fieldErrors) {
        ApiResponse<Void> r = new ApiResponse<>();
        r.success = false;
        r.code = code;
        r.message = message;
        r.fieldErrors = fieldErrors;
        r.timestamp = Instant.now();
        return r;
    }

    public boolean isSuccess() { return success; }
    public String getCode() { return code; }
    public String getMessage() { return message; }
    public T getData() { return data; }
    public Map<String, String> getFieldErrors() { return fieldErrors; }
    public Instant getTimestamp() { return timestamp; }
}
