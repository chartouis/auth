package yzarr.auth.model.enums;

import lombok.AllArgsConstructor;
import lombok.Getter;

@Getter
@AllArgsConstructor
public enum ErrorCode {

    RATE_LIMITED(429, "Too many requests. Try again later."),
    FORBIDDEN(403, "Access denied"),
    CSRF_INVALID(403, "Missing or invalid CSRF token"),
    INVALID_REQUEST(400, "Invalid request"),
    INVALID_CREDENTIALS(401, "Email or Password are invalid"),
    PASSWORD_IS_TOO_SHORT(400, "Password is too short"),
    INVALID_CHARACTERS(400, "Password has invalid characters"),
    EMAIL_ALREADY_EXISTS(409, "Email already exists"),
    INVALID_EMAIL_FORMAT(400, "Invalid email format"),
    EMAIL_IS_NOT_VERIFIED(403, "Email is not verified"),
    EMAIL_IS_ALREADY_VERIFIED(409, "Email is already verified"),
    PENDING(202, "Try again later"),
    EXPIRED(400, "Token is expired"),
    EMAIL_ALREADY_SENT(429, "Token has already been sent to this email"),
    TOKEN_ROTATION_COOLDOWN(429, "Token rotation cooldown active. Please wait before requesting a new refresh token."),
    UNEXPECTED_ERROR(500, "This error means something bad happened on the backend"),
    TODO(500, "TODO CODE");

    private final int status;
    private final String message;
}