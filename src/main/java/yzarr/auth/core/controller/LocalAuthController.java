package yzarr.auth.core.controller;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import yzarr.auth.model.requests.ChangePasswordRequest;
import yzarr.auth.model.requests.LoginRequest;
import yzarr.auth.model.requests.RegisterRequest;
import yzarr.auth.service.AuthOrchestrator;
import yzarr.auth.core.AuthRateLimiter;

@RestController
@ConditionalOnProperty(name = "yzarr.auth.local-auth", havingValue = "true", matchIfMissing = true)
@RequiredArgsConstructor
public class LocalAuthController {

    private final AuthOrchestrator authOrchestrator;
    private final AuthRateLimiter limiter;

    @PostMapping("/auth/register")
    public void register(@RequestBody RegisterRequest req) {
        limiter.checkAccount(req.getEmail());
        authOrchestrator.register(req.getEmail(), req.getPassword());
    }

    @PostMapping("/auth/login")
    public void login(@RequestBody LoginRequest req, HttpServletRequest request, HttpServletResponse response) {
        limiter.checkAccount(req.getEmail());
        authOrchestrator.login(req.getEmail(), req.getPassword(), req.isRememberMe(), request, response);
    }

    @PostMapping("/api/password")
    public void changePassword(@RequestBody ChangePasswordRequest req, HttpServletRequest request) {
        limiter.checkAccount(req.getEmail());
        authOrchestrator.changePassword(req.getEmail(), req.getPassword(), req.getNewPassword(), request);
    }
}
