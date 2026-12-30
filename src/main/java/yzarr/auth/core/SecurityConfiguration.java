package yzarr.auth.core;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfException;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import yzarr.auth.AuthProperties;
import yzarr.auth.model.enums.ErrorCode;

@Configuration
@EnableWebSecurity
public class SecurityConfiguration {

    private final Filter filter;
    private final UserDetailsService userDetailsService;
    private final BCryptPasswordEncoder encoder;
    private final CustomOidcUserService customOidcUserService;
    private final OauthSuccessHandler oauthSuccessHandler;
    private final AuthProperties props;

    public SecurityConfiguration(UserDetailsService userDetailsService, Filter filter, BCryptPasswordEncoder encoder,
            CustomOidcUserService customOidcUserService, OauthSuccessHandler oauthSuccessHandler,
            AuthProperties props) {
        this.userDetailsService = userDetailsService;
        this.filter = filter;
        this.encoder = encoder;
        this.customOidcUserService = customOidcUserService;
        this.oauthSuccessHandler = oauthSuccessHandler;
        this.props = props;
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http, AuthRateLimiter limiter,
            UrlBasedCorsConfigurationSource corsConfigurationSource,
            ObjectProvider<ClientRegistrationRepository> clients) throws Exception {

        if (!props.isEnableAuth()) {
            http
                    .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                    .csrf(csrf -> csrf.disable());
            return http.build();
        }

        AuthSettings.validate(props, clients.getIfAvailable());
        CookieCsrfTokenRepository csrfTokens = new CookieCsrfTokenRepository();
        csrfTokens.setCookieCustomizer(cookie -> cookie.httpOnly(true).secure(props.isSecure())
                .sameSite(props.getSameSite()).path("/"));

        http
                .cors(cors -> cors.configurationSource(corsConfigurationSource))
                .csrf(csrf -> csrf.csrfTokenRepository(csrfTokens))
                .logout(AbstractHttpConfigurer::disable)
                .exceptionHandling(errors -> errors.accessDeniedHandler((request, response, ex) ->
                        GlobalExceptionHandler.write(response, request,
                                ex instanceof CsrfException ? ErrorCode.CSRF_INVALID : ErrorCode.FORBIDDEN)))
                .addFilterBefore(new RateLimitFilter(limiter), CsrfFilter.class)
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/auth/**")
                        .permitAll()
                        .anyRequest().authenticated())

                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterBefore(filter, UsernamePasswordAuthenticationFilter.class);

        if (props.isOauth()) {
            http.oauth2Login(oauth -> oauth
                    .userInfoEndpoint(u -> u.oidcUserService(customOidcUserService)
                            .userService(request -> {
                                throw new OAuth2AuthenticationException("openid_required");
                            }))
                    .failureHandler((request, response, ex) ->
                            GlobalExceptionHandler.write(response, request, ErrorCode.INVALID_CREDENTIALS))
                    .successHandler(oauthSuccessHandler));
        }
        return http.build();
    }

    @Bean
    @ConditionalOnProperty(name = "yzarr.auth.local-auth", havingValue = "true", matchIfMissing = true)
    public AuthenticationProvider authenticationProvider() {
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider(userDetailsService);
        provider.setPasswordEncoder(encoder);
        return provider;
    }

    @Bean
    @ConditionalOnProperty(name = "yzarr.auth.local-auth", havingValue = "true", matchIfMissing = true)
    public AuthenticationManager authenticationManager(AuthenticationConfiguration config) throws Exception {
        return config.getAuthenticationManager();
    }

}
