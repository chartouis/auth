package yzarr.auth.core.controller;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import yzarr.auth.service.AuthOrchestrator;

@RestController
@ConditionalOnProperty(name = "yzarr.auth.local-auth", havingValue = "true", matchIfMissing = true)
@RequestMapping("/auth/verify/2fa")
@ConditionalOnProperty(name = "yzarr.auth.two-fa")
@RequiredArgsConstructor
public class TwoFactorVerificationController {

    private final AuthOrchestrator authOrchestrator;

    @PostMapping
    public void verify2FA(@RequestParam("token") String token) {
        authOrchestrator.verify2fa(token);
    }

    @PostMapping("/status")
    public void check2faStatus(HttpServletRequest request, HttpServletResponse response) {
        authOrchestrator.check2faStatus(request, response);
    }
}
