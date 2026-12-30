package yzarr.auth.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoderFactory;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.util.UriComponentsBuilder;

import jakarta.servlet.http.Cookie;
import yzarr.auth.service.JwtService;
import yzarr.auth.service.TokenService;
import yzarr.auth.core.CustomOidcUserService;
import yzarr.auth.model.User;
import yzarr.auth.model.enums.AuthProvider;
import yzarr.auth.repo.UserRepo;

@SpringBootTest(classes = {TestApplication.class, OAuthOnlyIntegrationTest.ProviderStub.class}, properties = {
        "yzarr.auth.local-auth=false", "yzarr.auth.oauth=true",
        "yzarr.auth.email-verification=true", "yzarr.auth.two-fa=true",
        "yzarr.auth.frontend-url=https://frontend.example", "yzarr.auth.refresh-cooldown-ms=0",
        "yzarr.auth.jwt-secret=dGVzdHNlY3JldGtleXRlc3RzZWNyZXRrZXl0ZXN0c2Vj",
        "spring.security.oauth2.client.registration.google.client-id=test",
        "spring.security.oauth2.client.registration.google.client-secret=test",
        "spring.security.oauth2.client.registration.google.scope=openid,email,profile",
        "spring.security.oauth2.client.provider.google.token-uri=https://provider.invalid/token",
        "spring.jpa.hibernate.ddl-auto=create-drop"
})
class OAuthOnlyIntegrationTest {

    @TestConfiguration
    static class ProviderStub {
        @Bean
        OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> tokenClient() {
            return request -> {
                var exchange = request.getAuthorizationExchange();
                var nonce = exchange.getAuthorizationRequest().getAdditionalParameters().get("nonce");
                var code = exchange.getAuthorizationResponse().getCode();
                return OAuth2AccessTokenResponse.withToken("stub-access")
                        .tokenType(OAuth2AccessToken.TokenType.BEARER)
                        .additionalParameters(Map.of("id_token", code + ":" + nonce)).build();
            };
        }

        @Bean
        JwtDecoderFactory<ClientRegistration> decoderFactory() {
            return registration -> token -> {
                String[] fields = token.split(":");
                return Jwt.withTokenValue(token).header("alg", "RS256")
                        .issuer("https://accounts.google.com").subject(fields[0])
                        .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(300))
                        .claim("nonce", fields[1]).claim("email", fields[0] + "@example.org")
                        .claim("email_verified", !"unverified".equals(fields[0])).build();
            };
        }
    }

    @Autowired UserRepo users;
    MockMvc mvc;

    @BeforeEach
    void setup(@Autowired WebApplicationContext context, @Autowired CustomOidcUserService oidc) {
        oidc.setRetrieveUserInfo(request -> false);
        mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    }

    private MockHttpServletRequestBuilder protectedPost(String path) throws Exception {
        var csrf = mvc.perform(get("/auth/csrf").servletPath("/auth/csrf"))
                .andExpect(status().isOk()).andReturn().getResponse();
        return post(path).cookie(csrf.getCookie("XSRF-TOKEN")).header("X-XSRF-TOKEN", csrf.getContentAsString());
    }

    @Test
    void postWithoutCsrfIsRejected() throws Exception {
        mvc.perform(post("/auth/refresh").servletPath("/auth/refresh"))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("CSRF_INVALID"));
    }

    private ResultActions googleLogin(String code) throws Exception {
        var start = mvc.perform(get("/oauth2/authorization/google").servletPath("/oauth2/authorization/google"))
                .andExpect(status().is3xxRedirection()).andReturn();
        var url = UriComponentsBuilder.fromUriString(start.getResponse().getRedirectedUrl()).build();
        assertThat(url.getHost()).isEqualTo("accounts.google.com");
        String path = "/login/oauth2/code/google";
        String state = URLDecoder.decode(url.getQueryParams().getFirst("state"), StandardCharsets.UTF_8);
        return mvc.perform(get(path).servletPath(path)
                .session((MockHttpSession) start.getRequest().getSession(false))
                .param("code", code).param("state", state));
    }

    @Test
    void firstAndReturningGoogleLoginRefreshAndLogout() throws Exception {
        var response = googleLogin("alice").andExpect(redirectedUrl("https://frontend.example"))
                .andExpect(cookie().exists("ACCESS_TOKEN")).andExpect(cookie().exists("REFRESH_TOKEN"))
                .andReturn().getResponse();
        User user = users.findByEmail("alice@example.org").orElseThrow();
        assertThat(user.getProvider()).isEqualTo(AuthProvider.GOOGLE);
        assertThat(user.getProviderSubject()).isEqualTo("alice");
        assertThat(user.getPasswordHash()).isNull();
        assertThat(user.isEmailVerified()).isTrue();
        googleLogin("alice").andExpect(redirectedUrl("https://frontend.example"));
        assertThat(users.findByEmail("alice@example.org").orElseThrow().getId()).isEqualTo(user.getId());

        mvc.perform(protectedPost("/api/test").servletPath("/api/test").cookie(response.getCookie("ACCESS_TOKEN")))
                .andExpect(status().isOk());
        var refresh = mvc.perform(protectedPost("/auth/refresh").servletPath("/auth/refresh")
                .cookie(response.getCookie("REFRESH_TOKEN"))).andExpect(status().isOk()).andReturn().getResponse();
        mvc.perform(protectedPost("/auth/refresh/logout").servletPath("/auth/refresh/logout")
                .cookie(refresh.getCookie("REFRESH_TOKEN"))).andExpect(status().isOk());
    }

    @Test
    void localRoutesAreAbsentEvenWithEmailFeaturesEnabled() {
        var mappings = mvc.getDispatcherServlet().getWebApplicationContext()
                .getBean("requestMappingHandlerMapping",
                        org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping.class);
        assertThat(mappings.getHandlerMethods().keySet()).flatExtracting(info -> info.getPatternValues())
                .contains("/auth/refresh", "/auth/refresh/logout")
                .doesNotContain("/auth/register", "/auth/login", "/api/password", "/auth/password/reset/request",
                        "/auth/password/reset/confirm", "/auth/verify/email", "/auth/verify/2fa", "/auth/verify/2fa/status");
    }

    @Test
    void previousLocalSessionsDoNotCarryOver(@Autowired JwtService jwt, @Autowired TokenService tokens)
            throws Exception {
        User user = users.save(new User("previous@example.org", "hash"));
        Cookie access = new Cookie("ACCESS_TOKEN", jwt.generateToken(user.getId().toString()));
        Cookie refresh = new Cookie("REFRESH_TOKEN", tokens.generateRefreshToken(user, false));
        mvc.perform(protectedPost("/api/test").servletPath("/api/test").cookie(access))
                .andExpect(status().isUnauthorized());
        mvc.perform(protectedPost("/auth/refresh").servletPath("/auth/refresh").cookie(refresh))
                .andExpect(status().isUnauthorized()).andExpect(cookie().doesNotExist("ACCESS_TOKEN"));
    }

    @Test
    void returningGoogleUserKeepsIdAfterEmailChange() throws Exception {
        User user = new User("old@example.org", null);
        user.setProvider(AuthProvider.GOOGLE);
        user.setProviderSubject("renamed");
        users.save(user);
        googleLogin("renamed").andExpect(redirectedUrl("https://frontend.example"));
        assertThat(users.findByEmail("renamed@example.org").orElseThrow().getId()).isEqualTo(user.getId());
        assertThat(users.existsByEmail("old@example.org")).isFalse();
    }

    @Test
    void existingLocalAccountIsNotLinkedByEmail() throws Exception {
        users.save(new User("local@example.org", "hash"));
        googleLogin("local").andExpect(status().isUnauthorized()).andExpect(cookie().doesNotExist("ACCESS_TOKEN"));
        assertThat(users.findByEmail("local@example.org").orElseThrow().isEmailVerified()).isFalse();
    }

    @Test
    void unverifiedGoogleEmailCannotCreateAnAccount() throws Exception {
        googleLogin("unverified").andExpect(status().isUnauthorized())
                .andExpect(cookie().doesNotExist("ACCESS_TOKEN"));
        assertThat(users.existsByEmail("unverified@example.org")).isFalse();
    }
}
