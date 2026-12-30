package yzarr.auth.core;

import java.io.IOException;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import tools.jackson.databind.json.JsonMapper;
import yzarr.auth.model.AuthException;
import yzarr.auth.model.TokenException;
import yzarr.auth.model.enums.ErrorCode;
import yzarr.auth.model.response.ErrorMessage;

@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    static void write(HttpServletResponse response, HttpServletRequest request, ErrorCode code) throws IOException {
        response.setStatus(code.getStatus());
        response.setContentType("application/json");
        response.getOutputStream().write(JSON.writeValueAsBytes(body(code, request)));
    }

    @ExceptionHandler(AuthException.class)
    public ResponseEntity<ErrorMessage> handleAuth(AuthException ex, HttpServletRequest req) {
        var response = ResponseEntity.status(ex.getCode().getStatus());
        if (ex.getCode() == ErrorCode.RATE_LIMITED) {
            response.header("Retry-After", "60");
        }
        return response.body(body(ex.getCode(), req));
    }

    static ErrorMessage body(ErrorCode code, HttpServletRequest req) {
        return ErrorMessage.builder()
                .status(code.getStatus())
                .code(code.name())
                .message(code.getMessage())
                .path(req.getRequestURI())
                .build();
    }

    @ExceptionHandler(TokenException.class)
    public ResponseEntity<ErrorMessage> handleToken(
            TokenException ex,
            HttpServletRequest req) {
        return ResponseEntity.status(ex.getReason().getStatus())
                .body(
                        ErrorMessage.builder()
                                .status(ex.getReason().getStatus())
                                .code(ex.getReason().name())
                                .message(ex.getType() + " token: " + ex.getReason().getMessage())
                                .path(req.getRequestURI())
                                .build());
    }
}
