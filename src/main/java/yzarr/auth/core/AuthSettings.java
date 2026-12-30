package yzarr.auth.core;

import java.net.URI;
import java.util.Base64;
import java.util.Set;

import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;

import yzarr.auth.AuthProperties;

final class AuthSettings {
    private AuthSettings() {}

    static void validate(AuthProperties props, ClientRegistrationRepository clients) {
        Assert.state(props.isLocalAuth() || props.isOauth(),
                "Enable yzarr.auth.local-auth or yzarr.auth.oauth when auth is enabled");
        String keyError = "yzarr.auth.jwt-secret must be Base64 encoding at least 32 random bytes";
        Assert.hasText(props.getJwtSecret(), keyError);
        try {
            Assert.state(Base64.getDecoder().decode(props.getJwtSecret()).length >= 32, keyError);
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException(keyError);
        }
        URI origin = webUrl(props.getFrontendUrl(), "frontend-url");
        Assert.state(origin.getRawPath().isEmpty() && origin.getQuery() == null && origin.getFragment() == null,
                "yzarr.auth.frontend-url must be an origin without a trailing slash, path, query or fragment");
        Assert.state(props.isSecure() || loopback(origin), "Only use yzarr.auth.secure=false for loopback development");
        Assert.state(Set.of("Strict", "Lax", "None").contains(props.getSameSite())
                && (props.isSecure() || !"None".equals(props.getSameSite())),
                "yzarr.auth.same-site must be Strict, Lax or None (None requires Secure)");
        Assert.state(props.isHttpOnly(), "yzarr.auth.http-only must be true");
        Assert.state(props.getRequestsPerMinute() > 0 && props.getAttemptsPerMinute() > 0,
                "Authentication rate limits must be positive");
        Assert.state(props.getAccessTokenExpiryMs() >= 1000 && props.getAbsoluteExpiryMs() >= 1000
                && props.getShortAbsoluteExpiryMs() >= 1000 && props.getRefreshTokenExpiryMs() >= 1000
                && props.getChallengeTokenExpiryMs() >= 1000 && props.getTwoFactorTokenExpiryMs() >= 1000
                && props.getEmailVerificationTokenExpiryMs() >= 1000 && props.getPasswordResetTokenExpiryMs() >= 1000,
                "Authentication token lifetimes must be at least 1000 ms");
        Assert.state(props.getTokenSendCooldownMs() >= 0 && props.getRefreshCooldownMs() >= 0
                && (!props.isRefreshTokenRotation() || props.getRefreshCooldownMs() < props.getAccessTokenExpiryMs()),
                "Cooldowns must be nonnegative and refresh cooldown must be shorter than access token lifetime");
        if (props.isLocalAuth()) {
            Assert.state(props.getMinPasswordLength() >= 8 && props.getMinPasswordLength() <= 72,
                    "yzarr.auth.min-password-length must be between 8 and 72");
            Assert.state(!props.isTwoFa() || props.isEmailVerification(), "Email 2FA requires email verification");
            if (props.isEmailVerification()) {
                Assert.hasText(props.getSmtpHost(), "yzarr.auth.smtp-host is required");
                Assert.state(props.getSmtpPort() > 0 && props.getSmtpPort() <= 65535, "Invalid yzarr.auth.smtp-port");
                Assert.state(!props.isMailDebug() || loopback(origin), "Disable SMTP debugging outside local development");
                Assert.state(StringUtils.hasText(props.getAppUsername()) && StringUtils.hasText(props.getAppPassword()),
                        "Email verification requires yzarr.auth.app-username and yzarr.auth.app-password");
            }
        }
        if (props.isOauth()) {
            webUrl(props.getOauthRedirectUrl(), "oauth-redirect-url");
            var client = clients == null ? null : clients.findByRegistrationId("google");
            Assert.state(client != null && client.getScopes().containsAll(Set.of("openid", "email"))
                    && StringUtils.hasText(client.getClientId()) && StringUtils.hasText(client.getClientSecret()),
                    "Configure the google registration with client ID, secret, openid and email");
        }
    }

    private static URI webUrl(String value, String property) {
        URI uri = URI.create(value);
        Assert.state(uri.getHost() != null && uri.getUserInfo() == null
                && ("https".equals(uri.getScheme()) || ("http".equals(uri.getScheme()) && loopback(uri))),
                "yzarr.auth." + property + " requires HTTPS or loopback HTTP");
        return uri;
    }

    private static boolean loopback(URI uri) {
        return Set.of("localhost", "127.0.0.1", "[::1]").contains(uri.getHost());
    }
}
