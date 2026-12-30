package yzarr.auth.core;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.time.Clock;
import org.junit.jupiter.api.Test;
import yzarr.auth.AuthProperties;
import yzarr.auth.model.AuthException;

class AuthRateLimiterTest {
    @Test
    void separateBudgetsResetEachMinute() {
        var props = new AuthProperties();
        props.setRequestsPerMinute(1);
        props.setAttemptsPerMinute(1);
        Clock clock = mock(Clock.class);
        var limiter = new AuthRateLimiter(props, clock);
        limiter.checkAccount("A@example.com");
        assertThatThrownBy(() -> limiter.checkAccount("a@example.com")).isInstanceOf(AuthException.class);
        limiter.checkAccount("b@example.com");
        assertThat(limiter.allowAddress("127.0.0.1")).isTrue();
        assertThat(limiter.allowAddress("127.0.0.1")).isFalse();
        when(clock.millis()).thenReturn(60000L);
        limiter.checkAccount("a@example.com");
        assertThat(limiter.allowAddress("127.0.0.1")).isTrue();
    }
}
