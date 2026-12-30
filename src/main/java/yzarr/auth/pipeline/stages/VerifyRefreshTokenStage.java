package yzarr.auth.pipeline.stages;

import org.springframework.stereotype.Component;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import yzarr.auth.model.TokenException;
import yzarr.auth.model.User;
import yzarr.auth.model.enums.TokenFailureReason;
import yzarr.auth.model.enums.TokenType;
import yzarr.auth.pipeline.AuthContext;
import yzarr.auth.service.CookieService;
import yzarr.auth.service.TokenService;

@Component
@Slf4j
@RequiredArgsConstructor
public class VerifyRefreshTokenStage implements AuthStage {
    private final TokenService tokenService;
    private final CookieService cookieService;

    @Override
    public AuthContext process(AuthContext context) {
        String token = cookieService.getRefreshToken(context.getRequest());
        User user = tokenService.getUserByToken(token, TokenType.REFRESH_TOKEN);

        if (!context.getProps().allowsSession(user)) {
            throw new TokenException(TokenType.REFRESH_TOKEN, TokenFailureReason.INVALID);
        }
        context.setUser(user);
        context.setToken(token);
        return context;
    }

}
