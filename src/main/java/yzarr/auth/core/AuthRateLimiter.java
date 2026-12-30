package yzarr.auth.core;

import java.time.Clock;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import yzarr.auth.AuthProperties;
import yzarr.auth.model.AuthException;
import yzarr.auth.model.enums.ErrorCode;

@Component
public class AuthRateLimiter {
    private static final int MAX_KEYS = 50_000;
    private final Map<String, Integer> counts = new HashMap<>();
    private final AuthProperties props;
    private final Clock clock;
    private long window;

    @Autowired
    public AuthRateLimiter(AuthProperties props) {
        this(props, Clock.systemUTC());
    }

    AuthRateLimiter(AuthProperties props, Clock clock) {
        this.props = props;
        this.clock = clock;
    }

    public void checkAccount(String email) {
        if (email != null && email.length() <= 255 && !allow("account:" + email.strip().toLowerCase(Locale.ROOT),
                props.getAttemptsPerMinute())) {
            throw new AuthException(ErrorCode.RATE_LIMITED);
        }
    }

    boolean allowAddress(String address) {
        return allow("address:" + address, props.getRequestsPerMinute());
    }

    // Bound memory even during a burst of distinct addresses or account names.
    private synchronized boolean allow(String key, int limit) {
        long minute = clock.millis() / 60_000;
        if (window != minute) {
            counts.clear();
            window = minute;
        }
        int used = counts.getOrDefault(key, 0);
        if (used >= limit || (used == 0 && counts.size() >= MAX_KEYS)) {
            return false;
        }
        counts.put(key, used + 1);
        return true;
    }
}
