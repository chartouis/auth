package yzarr.auth.core;

import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import jakarta.servlet.http.HttpServletRequest;
import yzarr.auth.core.controller.MainController;
import yzarr.auth.model.enums.ErrorCode;
import yzarr.auth.model.response.ErrorMessage;

@RestControllerAdvice(basePackageClasses = MainController.class)
class RequestErrorHandler {
    @ExceptionHandler({HttpMessageNotReadableException.class, MissingServletRequestParameterException.class})
    ResponseEntity<ErrorMessage> badRequest(HttpServletRequest request) {
        return ResponseEntity.badRequest().body(GlobalExceptionHandler.body(ErrorCode.INVALID_REQUEST, request));
    }
}
