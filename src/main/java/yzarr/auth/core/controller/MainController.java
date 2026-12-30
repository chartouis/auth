package yzarr.auth.core.controller;

import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import yzarr.auth.service.AuthOrchestrator;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class MainController {

    private final AuthOrchestrator authOrchestrator;

    @GetMapping(value = "/csrf", produces = "text/plain")
    public String csrf(CsrfToken token, HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-store");
        return token.getToken();
    }

    @PostMapping("/refresh")
    public void refresh(HttpServletResponse response, HttpServletRequest request) {
        authOrchestrator.refresh(response, request);
    }

    @PostMapping("/refresh/logout")
    public void logout(HttpServletResponse response, HttpServletRequest request) {
        authOrchestrator.logout(response, request);
    }

}
