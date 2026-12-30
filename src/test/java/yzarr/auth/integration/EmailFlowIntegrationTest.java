package yzarr.auth.integration;

import static org.mockito.Mockito.*;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import jakarta.servlet.http.Cookie;
import yzarr.auth.model.enums.TokenType;
import yzarr.auth.service.MailService;

@SpringBootTest(classes = TestApplication.class, properties = {
        "yzarr.auth.email-verification=true", "yzarr.auth.two-fa=true",
        "yzarr.auth.app-username=sender@example.org", "yzarr.auth.app-password=test",
        "yzarr.auth.frontend-url=https://app.example",
        "yzarr.auth.jwt-secret=dGVzdHNlY3JldGtleXRlc3RzZWNyZXRrZXl0ZXN0c2Vj",
        "spring.jpa.open-in-view=false"
})
class EmailFlowIntegrationTest {
    private static final String EMAIL = "person@example.org";
    private static final String CREDENTIALS = "{\"email\":\"person@example.org\",\"password\":\"Password123!\"}";

    @MockitoBean MailService mail;
    private MockMvc mvc;
    private Cookie csrf;
    private String header;

    @BeforeEach
    void setup(@Autowired WebApplicationContext context) throws Exception {
        mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
        var response = mvc.perform(get("/auth/csrf").servletPath("/auth/csrf"))
                .andExpect(status().isOk()).andReturn().getResponse();
        csrf = response.getCookie("XSRF-TOKEN");
        header = response.getContentAsString();
    }

    private MockHttpServletRequestBuilder submit(String path) {
        return post(path).servletPath(path).cookie(csrf).header("X-XSRF-TOKEN", header);
    }

    private String mailedToken(TokenType type) {
        var token = ArgumentCaptor.forClass(String.class);
        verify(mail).sendTokenEmail(eq(type), token.capture(), eq(EMAIL), anyString());
        return token.getValue();
    }

    @Test
    void verifyAddressApproveChallengeAndResetPassword() throws Exception {
        mvc.perform(submit("/auth/register").contentType("application/json").content(CREDENTIALS))
                .andExpect(status().isOk());
        mvc.perform(submit("/auth/verify/email").param("email", EMAIL)).andExpect(status().isOk());
        mvc.perform(submit("/auth/verify/email/confirm").param("token", mailedToken(TokenType.EMAIL_VERIFICATION)))
                .andExpect(status().isOk());
        var login = mvc.perform(submit("/auth/login").contentType("application/json").content(CREDENTIALS))
                .andExpect(cookie().doesNotExist("ACCESS_TOKEN")).andExpect(status().isOk()).andReturn().getResponse();
        mvc.perform(submit("/auth/verify/2fa").param("token", mailedToken(TokenType.TWO_FACTOR)))
                .andExpect(status().isOk());
        var approved = mvc.perform(submit("/auth/verify/2fa/status").cookie(login.getCookie("CHALLENGE")))
                .andExpect(status().isOk()).andExpect(cookie().maxAge("CHALLENGE", 0))
                .andExpect(cookie().exists("ACCESS_TOKEN")).andReturn().getResponse();
        mvc.perform(submit("/auth/password/reset/request").param("email", EMAIL)).andExpect(status().isOk());
        String reset = "{\"newPassword\":\"NewPassword123!\",\"token\":\"" + mailedToken(TokenType.PASSWORD_RESET) + "\"}";
        mvc.perform(submit("/auth/password/reset/confirm").contentType("application/json").content(reset))
                .andExpect(status().isOk());
        mvc.perform(submit("/auth/refresh").cookie(approved.getCookie("REFRESH_TOKEN")))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("ALREADY_REVOKED"));
    }

    @Test
    void malformedBodyHasConsistentError() throws Exception {
        mvc.perform(submit("/auth/login").contentType("application/json").content("{"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }
}
