package yzarr.auth.core;

import java.io.IOException;

import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import yzarr.auth.model.enums.ErrorCode;

@RequiredArgsConstructor
final class RateLimitFilter extends OncePerRequestFilter {
    private final AuthRateLimiter limiter;

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI().substring(request.getContextPath().length());
        return !(path.startsWith("/auth/") || path.startsWith("/oauth2/authorization/")
                || path.startsWith("/login/oauth2/code/") || path.equals("/api/password"));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        if (!limiter.allowAddress(request.getRemoteAddr())) {
            response.setHeader("Retry-After", "60");
            GlobalExceptionHandler.write(response, request, ErrorCode.RATE_LIMITED);
            return;
        }
        chain.doFilter(request, response);
    }
}
