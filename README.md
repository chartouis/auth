# yzarr-spring-boot-starter-auth

A plug-and-play authentication starter for Spring Boot applications. Drop it into your project and get JWT-based auth, OAuth2 login, and 2FA out of the box.

> Version 0.0.2 changes the database schema, CSRF requirements and email confirmation requests. See [Installation](#installation) before upgrading.

## Quick Start

Try either sign-in method in a new **Java 25, Spring Boot 4.0.5** app with Gradle dependency management. This local demo uses an in-memory H2 database. Accounts disappear when you stop the app. For persistent storage, follow [Installation](#installation).

### Set up once

1. In this repository, run `bash gradlew publishToMavenLocal`.
2. In your app, add these entries to `build.gradle`. Keep the standard `@SpringBootApplication` class.

```groovy
repositories {
    mavenLocal { content { includeGroup 'yzarr' } }
    mavenCentral()
}

dependencies {
    implementation 'org.springframework.boot:spring-boot-starter-web'
    implementation 'yzarr:yzarr-spring-boot-starter-auth:0.0.2'
    runtimeOnly 'com.h2database:h2'
}
```

3. Add these local settings to `src/main/resources/application.properties`. Use `secure=false` only for local HTTP.

```properties
spring.datasource.url=jdbc:h2:mem:authdemo
yzarr.auth.jwt-secret=${JWT_SECRET}
yzarr.auth.frontend-url=http://localhost:5173
yzarr.auth.secure=false
```

4. In your app's terminal, run `export JWT_SECRET="$(openssl rand -base64 32)"`. Choose one option below.

### Option A — Email and password

This is the default. Run `bash gradlew bootRun` in your app. From a page at `http://localhost:5173`, run this in the browser console to register, sign in and call a protected endpoint.

```js
const api = "http://localhost:8080";
const csrf = await fetch(api + "/auth/csrf", { credentials: "include" });
const headers = { "Content-Type": "application/json", "X-XSRF-TOKEN": await csrf.text() };
const body = JSON.stringify({ email: "demo@example.com", password: "DemoPassword123!" });

for (const path of ["/auth/register", "/auth/login", "/api/test"]) {
  const res = await fetch(api + path, { method: "POST", credentials: "include", headers, body });
  console.log(path, res.status); // Expect 200 for all three on a fresh database.
}
```

### Option B — Google only

In your Google OAuth web client, register `http://localhost:8080/login/oauth2/code/google` as an authorized redirect URI. Set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in the backend environment. Append these properties and run `bash gradlew bootRun`.

```properties
yzarr.auth.local-auth=false
yzarr.auth.oauth=true
spring.security.oauth2.client.registration.google.client-id=${GOOGLE_CLIENT_ID}
spring.security.oauth2.client.registration.google.client-secret=${GOOGLE_CLIENT_SECRET}
spring.security.oauth2.client.registration.google.scope=openid,email,profile
```

Add one link to your frontend at `http://localhost:5173`. The first sign-in creates an account. Later sign-ins reuse it and return you to the frontend.

```html
<a href="http://localhost:8080/oauth2/authorization/google">Continue with Google</a>
```

For either option, see [browser requests](#5-make-authenticated-browser-requests) for cookies, CSRF and logout.

---

## What it does

This starter auto-configures a full authentication layer into your Spring Boot app the moment it lands on your classpath. If you don't need OAuth, 2FA, or even auth at all, you can turn any of it off via `application.properties`.

Out of the box you get:

- JWT-based stateless authentication (access + refresh token flow)
- Refresh token rotation
- Email verification flow
- Two-factor authentication via email
- Password reset via email
- Change password (authenticated)
- Google sign-in using OpenID Connect
- Auto-configured security filter chain
- Cookie-based token transport (HttpOnly, Secure, SameSite)

---

## Installation

Version `0.0.2` targets Java 25 and Spring Boot 4.0.5 with Spring MVC and JPA. Use a standard `@SpringBootApplication` at the root of your application's packages. The starter registers its own packages alongside yours. It supplies the default security chain, so remove any competing catch-all chain. No Boot exclusions or manual starter imports are needed.

### 1. Publish locally

From the starter checkout with JDK 25 selected, run `bash gradlew publishToMavenLocal`. Run it again after changing the library. For CI or teammates, publish the same artifact to a shared repository accessible to those builds.

### 2. Add the dependency

In the consumer's `build.gradle` with Spring Boot dependency management enabled, use the following configuration.

```groovy
repositories {
    mavenLocal { content { includeGroup 'yzarr' } }
    mavenCentral()
}

dependencies {
    implementation 'org.springframework.boot:spring-boot-starter-web'
    implementation 'org.springframework.boot:spring-boot-starter-data-jpa'
    runtimeOnly 'org.postgresql:postgresql'
    implementation 'yzarr:yzarr-spring-boot-starter-auth:0.0.2'
}
```

### 3. Configure the consuming application

Generate a persistent per-environment signing key once with `openssl rand -base64 32`. Store it as `JWT_SECRET` in a secret store and share it across replicas. Changing it invalidates access tokens.

```properties
spring.datasource.url=${DB_URL}
spring.datasource.username=${DB_USER}
spring.datasource.password=${DB_PASSWORD}
spring.jpa.hibernate.ddl-auto=validate

yzarr.auth.jwt-secret=${JWT_SECRET}
yzarr.auth.frontend-url=https://app.example.com
```

Use the frontend origin without a trailing slash. For loopback development only, set `yzarr.auth.frontend-url=http://localhost:5173` and `yzarr.auth.secure=false` when using HTTP. Keep the frontend and backend on the same site for the default Strict cookies. Use the same hostname on both local ports. Serve protected endpoints under `/api` because that is the access cookie's path.

### 4. Prepare PostgreSQL

The starter ships [versioned SQL](src/main/resources/yzarr/auth/postgresql) outside automatic migration discovery. Run the scripts through your application's migration process once, in order, before starting with `ddl-auto=validate`. Use your own migration numbering if necessary.

- For an empty schema, apply `V1__auth_tables.sql` and `V2__google_identity.sql`.
- For the original 0.0.1 PostgreSQL tables, back up the database, compare your schema to V1 and apply only V2 if it matches. V2 clears Google password hashes. Backfill `provider_subject` for existing Google rows from verified Google subject IDs before enabling sign-in. An email address alone cannot establish that mapping.
- The starter owns `users`, `refresh_tokens` and `verification_tokens`. Resolve any name conflicts before applying the scripts. The scripts assume Spring's default column names.
- For a throwaway database only, Hibernate's `create-drop` can create tables directly from the entities.

### 5. Make authenticated browser requests

Google sign-in starts with a normal navigation [described below](#google-only-signup-and-sign-in). For POST, PUT, PATCH and DELETE, fetch a CSRF token first. The starter uses [Spring Security CSRF protection](https://docs.spring.io/spring-security/reference/servlet/exploits/csrf.html). Spring sets an HttpOnly cookie and returns the header value as plain text. Include credentials on both calls. This applies to login, registration, refresh, logout and your own API writes.

```js
const backend = "http://localhost:8080";

async function post(path, body) {
  const csrf = await fetch(backend + "/auth/csrf", { credentials: "include" });
  if (!csrf.ok) throw new Error("Could not obtain a CSRF token");
  return fetch(backend + path, {
    method: "POST",
    credentials: "include",
    headers: {
      "X-XSRF-TOKEN": await csrf.text(),
      "Content-Type": "application/json"
    },
    body: JSON.stringify(body)
  });
}

// Example after sign-in
await post("/auth/refresh/logout");
```

Clients may reuse the token in memory while its cookie is valid. Fetch a new token after sign-in or a `CSRF_INVALID` response. For local email/password login, call `post("/auth/login", { email, password, rememberMe: false })`. Read-only API requests need `credentials: "include"`.

---

## Configuration reference

All properties are prefixed with `yzarr.auth`.

### Feature toggles

| Property                 | Default | Description                                                                    |
| ------------------------ | ------- | ------------------------------------------------------------------------------ |
| `enable-auth`            | `true`  | Master switch. Set to `false` to permit all requests (useful in dev)           |
| `email-verification`     | `false` | Require email verification before login                                        |
| `two-fa`                 | `false` | Enable two-factor authentication via email. Requires `email-verification=true` |
| `local-auth`             | `true`  | Enable email/password signup, login and related password and verification routes |
| `oauth`                  | `false` | Enable Google sign-in using OpenID Connect                                     |
| `refresh-token-rotation` | `true`  | Issue a new refresh token on every `/auth/refresh` call                        |

### Token expiry

| Property                             | Default                | Description                                                       |
| ------------------------------------ | ---------------------- | ----------------------------------------------------------------- |
| `access-token-expiry-ms`             | `900000` (15 min)      | Access token lifetime                                             |
| `refresh-token-expiry-ms`            | `2592000000` (30 days) | Refresh token lifetime when rememberMe=true                       |
| `short-absolute-expiry-ms`           | `3600000` (1 hour)     | Refresh token lifetime when rememberMe=false                      |
| `absolute-expiry-ms`                 | `7776000000` (90 days) | Hard cap on refresh token lifetime regardless of rotation         |
| `email-verification-token-expiry-ms` | `3600000` (1 hour)     | Email verification link lifetime                                  |
| `password-reset-token-expiry-ms`     | `300000` (5 min)       | Password reset link lifetime                                      |
| `two-factor-token-expiry-ms`         | `600000` (10 min)      | 2FA token lifetime                                                |
| `challenge-token-expiry-ms`          | `600000` (10 min)      | 2FA challenge cookie lifetime                                     |
| `token-send-cooldown-ms`             | `60000` (1 min)        | Minimum time between sending the same token type to the same user |
| `refresh-cooldown-ms`                | `300000` (5 min)       | Minimum time between refresh token rotations                      |

### Security

| Property              | Default     | Description                                                                          |
| --------------------- | ----------- | ------------------------------------------------------------------------------------ |
| `jwt-secret`          | unset | **Required.** Base64-encoded HMAC secret for signing JWTs. Must be at least 256 bits |
| `min-password-length` | `8`         | Minimum of 8 characters. Passwords are limited to 72 UTF-8 bytes                                                     |

### Request limits

The starter counts requests in fixed one-minute windows per JVM. `requests-per-minute` defaults to 60 per client address across auth routes, including CSRF, Google redirects and callbacks, polling and password changes. `attempts-per-minute` defaults to 10 per normalized email across local login, registration, password changes and email requests. Both count successful requests too. A limit returns 429 and a conservative `Retry-After: 60`. The map admits at most 50,000 distinct keys per window.

When running behind a trusted proxy, configure client address handling there. The starter uses the servlet remote address. Enforce shared limits at the gateway for multiple instances and allow for shared IP addresses. The counters reset on restart.

### Cookies

| Property    | Default    | Description                                                                |
| ----------- | ---------- | -------------------------------------------------------------------------- |
| `http-only` | `true`     | Required for auth cookies                                          |
| `secure`    | `true`     | Set Secure flag on auth cookies. Set to `false` for local HTTP development |
| `same-site` | `"Strict"` | SameSite cookie policy (`Strict`, `Lax`, `None`)                           |

### CORS & URLs

| Property             | Default | Description                                                                           |
| -------------------- | ------- | ------------------------------------------------------------------------------------- |
| `frontend-url`       | `""`    | **Required.** Allowed CORS origin. Also used as OAuth redirect base                   |
| `oauth-redirect-url` | `""`    | Where to redirect after a successful OAuth login. Defaults to `frontend-url` if blank |

### SMTP for local email verification and 2FA

| Property       | Default               | Description                                             |
| -------------- | --------------------- | ------------------------------------------------------- |
| `mail-from`    | `app-username`        | Authorized sender address |
| `app-username` | unset                 | SMTP username                                     |
| `app-password` | unset           | SMTP password / app password                            |
| `smtp-host`    | `"smtp.gmail.com"`    | SMTP server host                                        |
| `smtp-port`    | `587`                 | SMTP server port                                        |
| `mail-debug`   | `false`               | Log full SMTP conversation (never enable in production) |

SMTP requires authenticated STARTTLS. Check delivery with your own SMTP provider before enabling these features. The frontend must handle the email links. Registration creates the user, then the client requests an email via POST `/auth/verify/email`.

Links use the frontend origin and include a `#token=...` fragment. Read it with `new URLSearchParams(location.hash.slice(1)).get("token")`, remove it from browser history, and ask the user to confirm. Submit email and 2FA tokens in form data with `Content-Type: application/x-www-form-urlencoded`, the CSRF header and credentials. Never log token values.

| Frontend link path | Backend POST after confirmation |
| --- | --- |
| `/auth/verify/email` | `/auth/verify/email/confirm` |
| `/auth/verify/2fa` | `/auth/verify/2fa` |
| `/auth/verify/password-reset` | `/auth/password/reset/confirm` with JSON containing `token` and `newPassword` |

### Google-only signup and sign-in

Keep the database, JWT secret and frontend URL from the base setup. Add these settings to the consuming application. No SMTP credentials are needed for Google-only mode.

```properties
yzarr.auth.local-auth=false
yzarr.auth.oauth=true
yzarr.auth.oauth-redirect-url=http://localhost:5173/dashboard

spring.security.oauth2.client.registration.google.client-id=${GOOGLE_CLIENT_ID}
spring.security.oauth2.client.registration.google.client-secret=${GOOGLE_CLIENT_SECRET}
spring.security.oauth2.client.registration.google.scope=openid,email,profile
```

Register the backend callback `http://localhost:8080/login/oauth2/code/google` with Google for local development. In production use the public HTTPS backend URL. The `oauth-redirect-url` above is the frontend destination after login. Keep the Google client secret on the backend.

A single link starts both signup and sign-in. Use a browser navigation so redirects and cookies work.

```html
<a href="http://localhost:8080/oauth2/authorization/google">Continue with Google</a>
```

The first successful login creates a passwordless user with a verified Google email. The identity key uses [Google’s OpenID Connect subject](https://developers.google.com/identity/openid-connect/openid-connect). Returning users keep their account when their verified email changes. Sign-in fails if another account owns that email. The starter never links accounts by email alone.

Leave `local-auth=true` to allow both methods. When authentication is enabled, at least one method must be enabled. Turning off a method also blocks its existing access and refresh tokens while disabled.

#### Live sign-in check

In a staging environment, register the exact public backend callback URL with Google. Use a fresh Google test account and verify the frontend redirect, one new user row, access to a protected API and repeat login with the same UUID. Verify refresh after the rotation cooldown and confirm logout removes both auth cookies. The automated tests simulate Google and never use real credentials.

---

## Endpoints

The `/auth/**` endpoints do not require an access JWT. They still enforce CSRF for writes and check the appropriate session or verification token. The `/api/**` endpoints require an `ACCESS_TOKEN` cookie.

### Session and password endpoints

Refresh and logout are available in both modes. Registration, password login and password changes require `local-auth=true`.

| Method | Path                   | Body                                     | Cookies in      | Cookies out                                                | Description                                  |
| ------ | ---------------------- | ---------------------------------------- | --------------- | ---------------------------------------------------------- | -------------------------------------------- |
| `POST` | `/auth/register`       | `{ "email", "password" }`                | —               | —                                                          | Create a new account                         |
| `POST` | `/auth/login`          | `{ "email", "password", "rememberMe" }`  | —               | `ACCESS_TOKEN`, `REFRESH_TOKEN`                            | Log in and receive tokens                    |
| `POST` | `/auth/refresh`        | —                                        | `REFRESH_TOKEN` | `ACCESS_TOKEN` (+ new `REFRESH_TOKEN` if rotation enabled) | Refresh the access token                     |
| `POST` | `/auth/refresh/logout` | —                                        | `REFRESH_TOKEN` | Clears `ACCESS_TOKEN`, `REFRESH_TOKEN`                     | Log out and revoke refresh token             |
| `POST` | `/api/password`        | `{ "email", "password", "newPassword" }` | `ACCESS_TOKEN`  | —                                                          | Change password and revoke all refresh tokens |

### When `local-auth=true` and `email-verification=true`

| Method | Path                           | Params / Body                | Description                                   |
| ------ | ------------------------------ | ---------------------------- | --------------------------------------------- |
| `POST` | `/auth/verify/email/confirm`   | form field `token`                 | Verify email using the link from the email    |
| `POST` | `/auth/verify/email`           | form field `email`                 | Resend email verification link                |
| `POST` | `/auth/password/reset/request` | form field `email`                 | Send a password reset email                   |
| `POST` | `/auth/password/reset/confirm` | `{ "token", "newPassword" }` | Confirm password reset using token from email |

### When `local-auth=true` and `two-fa=true`

Password login starts an email challenge. Google sign-in uses the provider’s verification.

| Method | Path                      | Params / Body | Cookies in  | Cookies out                     | Description                                                                                                                           |
| ------ | ------------------------- | ------------- | ----------- | ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `POST` | `/auth/verify/2fa`        | form field `token`  | —           | —                               | Verify 2FA using the token from the email                                                 |
| `POST` | `/auth/verify/2fa/status` | —             | `CHALLENGE` | `ACCESS_TOKEN`, `REFRESH_TOKEN` | Poll every few seconds for approval. Returns 200 with tokens when approved, 202 while still pending |

---

## How the pipeline works

Every auth operation is a chain of small, single-purpose stages. Each stage receives an `AuthContext` (carrying email, password, user, tokens, request/response, and props), does one thing, and passes it to the next stage. A stage can call `context.stop()` to halt the chain early.

This makes the flow easy to follow in `AuthPipelineFactory`. A few examples:

**Register**

```
ValidEmail → ValidPassword → CreateAccount
```

**Login (no extras)**

```
ValidEmail → ValidPassword → Authenticate → IssueRefreshToken → IssueAccessToken
```

**Login (with email verification + 2FA)**

```
ValidEmail → ValidPassword → Authenticate → CheckEmailVerified
         → CheckCooldown → SendChallengeEmail
         (tokens are NOT issued here — user must complete 2FA first)
```

**Refresh (with rotation)**

```
VerifyRefreshToken → RotateRefreshToken → IssueAccessToken
```

**Change password**

```
VerifyAccessToken → ValidEmail → ValidPassword → VerifyAccountAndCurrentPassword
                  → ChangePassword → RevokeAllRefreshTokens
```

**Password reset (email flow)**

```
Request:  ValidEmail → CheckCooldown → SendPasswordResetEmail
Confirm:  VerifyResetToken → ChangePassword → RevokeAllRefreshTokens
```

**2FA status check**

```
ConsumeChallenge → IssueAccessToken → IssueRefreshToken
```

---

## Error responses

Authentication errors use this JSON structure.

```json
{
  "status": 401,
  "code": "INVALID_CREDENTIALS",
  "message": "Email or Password are invalid",
  "path": "/auth/login"
}
```

| Code                        | Status | Meaning                                               |
| --------------------------- | ------ | ----------------------------------------------------- |
| `CSRF_INVALID`              | 403    | Missing or invalid CSRF header or cookie |
| `RATE_LIMITED`              | 429    | Request budget exhausted |
| `INVALID_REQUEST`           | 400    | Malformed JSON or missing required parameter |
| `INVALID_CREDENTIALS`       | 401    | Wrong email or password                               |
| `PASSWORD_IS_TOO_SHORT`     | 400    | Password below minimum length                         |
| `INVALID_CHARACTERS`        | 400    | Password contains disallowed characters               |
| `INVALID_EMAIL_FORMAT`      | 400    | Email doesn't look like an email                      |
| `EMAIL_ALREADY_EXISTS`      | 409    | Registration with an existing email                   |
| `EMAIL_IS_NOT_VERIFIED`     | 403    | Login attempted before verifying email                |
| `EMAIL_IS_ALREADY_VERIFIED` | 409    | Verification attempted on an already-verified account |
| `EMAIL_ALREADY_SENT`        | 429    | Token resend attempted within the cooldown window     |
| `TOKEN_ROTATION_COOLDOWN`   | 429    | Refresh rotation attempted too soon                   |
| `PENDING`                   | 202    | 2FA email not yet confirmed                           |
| `UNEXPECTED_ERROR`          | 500    | Something went wrong on the server                    |

Token errors additionally carry the token type in the message (e.g. `REFRESH_TOKEN token: EXPIRED`).

---

## Accessing the authenticated user

Inside any protected endpoint, get the current user from the security context the standard Spring Security way:

```java
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import yzarr.auth.model.UserPrincipal;

@GetMapping("/api/me")
public String me(@AuthenticationPrincipal UserPrincipal principal) {
    return principal.getId().toString();
}
```

Or via `SecurityContextHolder`:

```java
UserPrincipal principal = (UserPrincipal) SecurityContextHolder
        .getContext().getAuthentication().getPrincipal();
```

---

## Notes

- The JWT subject is the user's UUID, not their email. Email can change; UUID cannot.
- `rememberMe=false` at login gives a 1-hour session. `rememberMe=true` gives a 30-day sliding window with a 90-day absolute hard cap.
- Refresh and email verification tokens are stored as SHA-256 hashes. Access JWTs remain valid until expiry unless their account or provider is disabled. Logout revokes the refresh token and clears the browser cookies.
- Refresh token rotation inherits the original token's `absoluteExpiry`, so rotating doesn't extend the hard cap.
- When 2FA is enabled, `email-verification` must also be `true`.
