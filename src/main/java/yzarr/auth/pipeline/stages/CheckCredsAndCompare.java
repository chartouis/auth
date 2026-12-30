package yzarr.auth.pipeline.stages;

import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

import lombok.RequiredArgsConstructor;
import yzarr.auth.model.AuthException;
import yzarr.auth.model.User;
import yzarr.auth.model.UserPrincipal;
import yzarr.auth.model.enums.ErrorCode;
import yzarr.auth.pipeline.AuthContext;
import yzarr.auth.service.UserService;

@Component
@RequiredArgsConstructor
public class CheckCredsAndCompare implements AuthStage {
    private final UserService userService;

    @Override
    public AuthContext process(AuthContext context) {
        if (!(context.getRequest().getUserPrincipal() instanceof Authentication auth)
                || !auth.isAuthenticated() || !(auth.getPrincipal() instanceof UserPrincipal principal)) {
            throw new AuthException(ErrorCode.INVALID_CREDENTIALS);
        }
        User user = userService.findUser(context.getEmail());
        if (!principal.getId().equals(user.getId())) {
            throw new AuthException(ErrorCode.INVALID_CREDENTIALS);
        }
        userService.matches(context.getPassword(), user);
        context.setUser(user);
        return context;
    }

}
