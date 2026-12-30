package yzarr.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;

import org.junit.jupiter.api.Test;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.JavaMailSenderImpl;

import yzarr.auth.AuthProperties;
import yzarr.auth.model.enums.TokenType;

class MailServiceTest {
    @Test
    void resetLinkUsesConfiguredFrontendAndSender() throws Exception {
        var props = new AuthProperties();
        props.setFrontendUrl("https://app.example");
        props.setMailFrom("sender@example.org");
        var sender = mock(JavaMailSender.class);
        var message = new JavaMailSenderImpl().createMimeMessage();
        when(sender.createMimeMessage()).thenReturn(message);
        new MailService(sender, props).sendTokenEmail(TokenType.PASSWORD_RESET, "sample",
                "user@example.org", "/auth/verify/password-reset");
        verify(sender).send(message);
        assertThat(message.getFrom()[0].toString()).isEqualTo("sender@example.org");
        assertThat(message.getContent().toString())
                .contains("https://app.example/auth/verify/password-reset#token=sample");
    }
}
