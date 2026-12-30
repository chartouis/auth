package yzarr.auth.service;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import yzarr.auth.AuthProperties;
import yzarr.auth.model.enums.RevokeReason;
import yzarr.auth.model.enums.TokenType;
import yzarr.auth.pipeline.AuthContext;
import yzarr.auth.pipeline.AuthPipeline;
import yzarr.auth.pipeline.AuthPipelineFactory;

@Service
public class AuthOrchestrator {

    private final AuthProperties props;
    private final AuthPipeline registerPipeline;
    private final AuthPipeline loginPipeline;
    private final AuthPipeline refreshPipeline;
    private final AuthPipeline verifyEmailPipeline;
    private final AuthPipeline verify2faPipeline;
    private final AuthPipeline check2faPipeline;
    private final AuthPipeline logoutPipeline;
    private final AuthPipeline requestPasswordReset;
    private final AuthPipeline confirmPasswordReset;
    private final AuthPipeline changePassword;
    private final AuthPipeline sendEmailVerification;

    public AuthOrchestrator(AuthPipelineFactory factory, AuthProperties props) {
        registerPipeline = factory.createRegister();
        loginPipeline = factory.createLogin();
        refreshPipeline = factory.createRefresh();
        verifyEmailPipeline = factory.createVerifyEmail();
        verify2faPipeline = factory.createVerify2fa();
        check2faPipeline = factory.createCheck2faStatus();
        logoutPipeline = factory.createLogout();
        requestPasswordReset = factory.createResetPasswordRequest();
        confirmPasswordReset = factory.createPasswordResetConfirm();
        changePassword = factory.createChangePassword();
        sendEmailVerification = factory.createSendEmailVerification();
        this.props = props;
    }

    public void register(String email, String password) {
        registerPipeline.execute(AuthContext.builder()
                .email(email)
                .password(password)
                .props(props)
                .build());
    }

    public void login(String email, String password, boolean rememberMe, HttpServletRequest request,
            HttpServletResponse response) {
        loginPipeline.execute(AuthContext.builder()
                .email(email)
                .password(password)
                .props(props)
                .rememberMe(rememberMe)
                .request(request)
                .response(response)
                .tokenType(TokenType.TWO_FACTOR)
                .build());
    }

    @Transactional
    public void refresh(HttpServletResponse response, HttpServletRequest request) {
        refreshPipeline.execute(AuthContext.builder()
                .request(request)
                .response(response)
                .props(props)
                .build());
    }

    public void sendEmailVerification(String email) {
        sendEmailVerification.execute(AuthContext.builder()
                .email(email)
                .tokenType(TokenType.EMAIL_VERIFICATION)
                .props(props)
                .build());
    }

    @Transactional
    public void verifyEmail(String token) {
        verifyEmailPipeline.execute(AuthContext.builder()
                .token(token)
                .props(props)
                .build());
    }

    @Transactional
    public void verify2fa(String token) {
        verify2faPipeline.execute(AuthContext.builder()
                .token(token)
                .props(props)
                .build());
    }

    @Transactional
    public void check2faStatus(HttpServletRequest request, HttpServletResponse response) {
        check2faPipeline.execute(AuthContext.builder()
                .request(request)
                .response(response)
                .props(props)
                .build());
    }

    @Transactional
    public void logout(HttpServletResponse response, HttpServletRequest request) {
        logoutPipeline.execute(AuthContext.builder()
                .response(response)
                .request(request)
                .props(props)
                .build());
    }

    public void requestPasswordReset(String email) {
        requestPasswordReset.execute(AuthContext.builder()
                .email(email)
                .props(props)
                .tokenType(TokenType.PASSWORD_RESET)
                .build());
    }

    @Transactional
    public void confirmPasswordReset(String token, String newPassword) {
        confirmPasswordReset.execute(AuthContext.builder()
                .token(token)
                .newPassword(newPassword)
                .props(props)
                .revokeReason(RevokeReason.PASSWORD_CHANGED)
                .build());
    }

    @Transactional
    public void changePassword(String email, String password, String newPassword, HttpServletRequest request) {
        changePassword.execute(AuthContext.builder()
                .request(request)
                .newPassword(newPassword)
                .email(email)
                .password(password)
                .props(props)
                .revokeReason(RevokeReason.PASSWORD_CHANGED)
                .build());

    }
}
