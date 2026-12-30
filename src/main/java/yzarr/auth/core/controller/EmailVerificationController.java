package yzarr.auth.core.controller;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import lombok.RequiredArgsConstructor;
import yzarr.auth.core.AuthRateLimiter;
import yzarr.auth.model.AuthException;
import yzarr.auth.model.enums.ErrorCode;
import yzarr.auth.model.requests.PasswordResetRequest;
import yzarr.auth.service.AuthOrchestrator;

@RestController
@ConditionalOnProperty(name = "yzarr.auth.local-auth", havingValue = "true", matchIfMissing = true)
@RequestMapping("/auth")
@ConditionalOnProperty(name = "yzarr.auth.email-verification")
@RequiredArgsConstructor
public class EmailVerificationController {

    private final AuthOrchestrator authOrchestrator;
    private final AuthRateLimiter limiter;

    @PostMapping("/verify/email/confirm")
    public void verifyEmail(@RequestParam("token") String token) {
        authOrchestrator.verifyEmail(token);
    }

    @PostMapping("/password/reset/request")
    public void requestPasswordReset(@RequestParam("email") String email) {
        limiter.checkAccount(email);
        try {
            authOrchestrator.requestPasswordReset(email);
        } catch (AuthException ex) {
            // Give the same response for missing, ineligible and recently notified accounts.
            if (ex.getCode() != ErrorCode.INVALID_CREDENTIALS && ex.getCode() != ErrorCode.EMAIL_ALREADY_SENT) {
                throw ex;
            }
        }
    }

    @PostMapping("/password/reset/confirm")
    public void confirmPasswordReset(@RequestBody PasswordResetRequest req) {
        authOrchestrator.confirmPasswordReset(req.getToken(), req.getNewPassword());
    }

    @PostMapping("/verify/email")
    public void sendEmailVerification(@RequestParam("email") String email) {
        limiter.checkAccount(email);
        authOrchestrator.sendEmailVerification(email);
    }

}
