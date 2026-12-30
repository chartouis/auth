package yzarr.auth.service;

import java.net.URI;

import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.web.util.UriComponentsBuilder;

import jakarta.mail.MessagingException;
import jakarta.mail.internet.MimeMessage;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import yzarr.auth.AuthProperties;
import yzarr.auth.model.enums.TokenType;

@Service
@RequiredArgsConstructor
@Slf4j
public class MailService {
    private final JavaMailSender javaMailSender;
    private final AuthProperties props;

    @Async("mailTaskExecutor")
    public void sendEmailVerificationMessage(String token, String to, String path) {
        sendTokenEmail(TokenType.EMAIL_VERIFICATION, token, to, path);
    }

    @Async("mailTaskExecutor")
    public void sendTokenEmail(TokenType tokenType, String token, String to, String path) {
        try {
            String verificationLink = buildVerificationLink(token, path);

            String html = buildEmailHtml(verificationLink);

            MimeMessage message = javaMailSender.createMimeMessage();
            MimeMessageHelper helper = new MimeMessageHelper(message, false, "UTF-8");

            helper.setFrom(props.getMailFrom() == null ? props.getAppUsername() : props.getMailFrom());
            helper.setTo(to);
            helper.setSubject(switch (tokenType) {
                case TWO_FACTOR -> "Confirm your sign-in";
                case PASSWORD_RESET -> "Reset your password";
                default -> "Verify your email";
            });
            helper.setText(html, true);

            javaMailSender.send(message);
            log.info("Mail sent: tokenType={}", tokenType);

        } catch (MessagingException | org.springframework.mail.MailException e) {
            log.error("Mail send failed: tokenType={} reason={}", tokenType, e.getClass().getSimpleName());
        }
    }

    private String buildVerificationLink(String token, String path) {
        return UriComponentsBuilder
                .fromUri(URI.create(props.getFrontendUrl()))
                .path(path)
                .fragment("token=" + token)
                .build()
                .toUriString();
    }

    private String buildEmailHtml(String link) {
        return """
                <html>
                    <body>
                        <p>Use this link to complete your request.</p>
                        <p>
                            <a href="%s">Click here to continue</a>
                        </p>
                        <p>If you did not request this, ignore this email.</p>
                    </body>
                </html>
                """.formatted(link);
    }
}
