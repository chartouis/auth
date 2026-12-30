package yzarr.auth;

import org.springframework.boot.context.properties.ConfigurationProperties;

import lombok.Getter;
import lombok.Setter;
import yzarr.auth.model.User;

@ConfigurationProperties(prefix = "yzarr.auth")
@Getter
@Setter
public class AuthProperties {

    // Must be changed in application.properties
    private String jwtSecret;
    private int requestsPerMinute = 60;
    private int attemptsPerMinute = 10;

    // RememberMe
    private Long refreshTokenExpiryMs = 1000L * 60L * 60L * 24L * 30L; // 30 days
    private Long absoluteExpiryMs = 1000L * 60L * 60L * 24L * 90L; // 90 days
    private Long shortAbsoluteExpiryMs = 1000L * 60L * 60L; // 1 hour
    private Long accessTokenExpiryMs = 1000L * 60L * 15L; // 15 minutes
    private Long emailVerificationTokenExpiryMs = 1000L * 60L * 60L;
    private Long passwordResetTokenExpiryMs = 1000L * 60L * 5L;
    private Long challengeTokenExpiryMs = 1000L * 600L;
    private Long twoFactorTokenExpiryMs = 1000L * 600L;
    private Long tokenSendCooldownMs = 1000L * 60L;
    private Long refreshCooldownMs = 1000L * 300L;

    private boolean enableAuth = true;
    private boolean refreshTokenRotation = true;
    private boolean emailVerification = false;

    // if true, then email verification should also be true
    private boolean twoFa = false;
    private boolean localAuth = true;
    private boolean oauth = false;

    // Cookie attributes
    private String sameSite = "Strict";
    private boolean httpOnly = true;
    private boolean secure = true;

    // Must be set in application.properties
    private String frontendUrl = "";
    private String oauthRedirectUrl;

    public String getOauthRedirectUrl() {
        return oauthRedirectUrl == null || oauthRedirectUrl.isBlank() ? frontendUrl : oauthRedirectUrl;
    }

    private short minPasswordLength = 8;

    // SMTP credentials
    private String appUsername;
    private String appPassword;
    private String mailFrom;

    private String smtpHost = "smtp.gmail.com";
    private int smtpPort = 587;
    private boolean mailDebug = false;

    public boolean allowsSession(User user) {
        return user.isActive() && switch (user.getProvider()) {
            case LOCAL -> localAuth;
            case GOOGLE -> oauth && user.getProviderSubject() != null;
        };
    }
}
