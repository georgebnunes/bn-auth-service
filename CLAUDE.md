# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Self-hosted REST auth service (Spring Boot 4, Java 25, Maven): registration, login, JWT access + refresh tokens, logout via
Redis blacklist, e-mail verification, e-mail OTP 2FA, password recovery, role-based authorization. Backed by PostgreSQL
and Redis. Routes are documented in `README.md` (all under `/api/v1`).

## Commands

```bash
./mvnw clean package -DskipTests        # build the jar (Dockerfile does the same, tests skipped)
./mvnw test                             # run all tests
./mvnw test -Dtest=ApplicationTests     # run one test class (add #method for a single method)
./mvnw spring-boot:run                  # run the app locally

docker compose -f docker-compose-local.yaml up -d   # only Postgres + Redis, for running the app from the IDE/Maven
docker compose up -d --build                        # Postgres + Redis + the app in a container (port 8080)
```

There is no linter configured. Requires JDK 25. The only existing test (`ApplicationTests`) is a context-load test, so it
needs Postgres and Redis reachable.

## Configuration gotchas

- Defaults in `application.yaml` target the **container** hostnames (`pgserver`, `redis`). Running from the IDE/Maven
  against `docker-compose-local.yaml` needs `POSTGRESQL_DB_URL=jdbc:postgresql://localhost:5432/bnauth` and
  `REDIS_HOST=localhost`. The default `POSTGRESQL_DB_URL` is the bare string `pgserver`, which is not a valid JDBC URL.
- `application.yaml` has `data.redis` and `security.oauth2` at the top level instead of under `spring:`, so Boot most
  likely ignores them (Redis falls back to localhost:6379). The GitHub scopes and the Google `redirect-uri`
  (`${baseUrl}`) are also malformed. Check this before relying on those settings.
- Schema is managed by Hibernate `ddl-auto: update`; there are no migrations.
- `DataInitializer` seeds `john` and `admin` (password `pass123`, enabled) only when the user table is empty.
- `EmailService` does not send mail: it logs the verification link, reset link and OTP at INFO. Read the app log to get
  tokens/OTPs during development. Links are hardcoded to `http://localhost:8080`.

## Architecture

Standard layering: `controller` -> `service` -> `repository` (Spring Data JPA) -> `entity`, with records in `dtos`.
Controllers return `ResponseEntity<?>` and map exceptions to `ErrorResponse`/`MessageResponse` themselves; there is no
global `@ControllerAdvice`.

**Request authentication** (`config/SecurityConfig`, `security/JwtAuthenticationFilter`): stateless, CSRF/form/basic
disabled. A public-route allowlist in `SecurityConfig.routesAllowed` is `permitAll`; everything else needs
authentication. When adding a public endpoint, add its path to that array. `JwtAuthenticationFilter` runs before
`UsernamePasswordAuthenticationFilter`: it rejects tokens found in the Redis blacklist (401), otherwise validates the JWT
via `JwtUtil`, loads the user through `CustomUserDetailsService`, and populates the `SecurityContext`. An invalid token
is only logged, so the request proceeds unauthenticated and is rejected later by the authorization rules. Role checks use
`@PreAuthorize` (method security is enabled on `Application`).

**Token lifecycle:**
- Login (`AuthController.login`) authenticates through `AuthenticationManager`. If the user has 2FA enabled it returns a
  `TwoFactorResponse` and e-mails an OTP; the client then calls `/auth/verify-2fa` to get tokens. Otherwise it returns
  an access token plus refresh token.
- Refresh tokens are JWTs that are also persisted (`RefreshToken` entity). `RefreshTokenService.createRefreshToken`
  deletes the user's existing refresh token first, so a user effectively has one refresh token at a time (a new login
  invalidates the previous device's refresh token).
- Logout (`LogoutService`) blacklists the access token in Redis (`blacklist:token:<jwt>`, TTL = remaining token
  lifetime) and deletes the user's refresh tokens. `logoutFromAllDevices` currently does the same as `logout`;
  `TokenBlackListService.blacklistAllUserTokens` is an unfinished stub.
- Users registered via `/registrations` start with `enabled=false` until e-mail verification
  (`EmailVerificationService`); a failed login for a disabled account falls into the generic `catch (Exception)` branch of
  `login` and is reported as "Account not verified".

**OAuth2 (Google/GitHub):** `CustomOAuth2UserService`, `OAuth2AuthenticationSuccessHandler`, the `OAuth2Provider` entity
and the oauth2-client starter exist, but `SecurityConfig` does not call `oauth2Login(...)`, so the flow is not wired into
the filter chain.

**Placeholder code:** `BlogPostController` is a demo resource with hardcoded data used to exercise role checks; it is not
part of the auth service proper.

## Conventions

### Java 25
Use Java 25 standards and best practices.

### REST & Spring
Constructor injection only (no field @Autowired) @Valid on request bodies. 
201 create, 200 query, 400 validation, 404 not found.
