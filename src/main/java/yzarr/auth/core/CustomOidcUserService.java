package yzarr.auth.core;

import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Component;

@Component
public class CustomOidcUserService extends OidcUserService {

    @Override
    public OidcUser loadUser(OidcUserRequest request) throws OAuth2AuthenticationException {
        var token = request.getIdToken();
        if (!"google".equals(request.getClientRegistration().getRegistrationId())
                || !"https://accounts.google.com".equals(token.getClaimAsString("iss"))
                || token.getSubject() == null || token.getSubject().isBlank()
                || token.getEmail() == null || token.getEmail().isBlank()
                || !Boolean.TRUE.equals(token.getEmailVerified())) {
            throw new OAuth2AuthenticationException("invalid_google_identity");
        }
        return super.loadUser(request);
    }
}
