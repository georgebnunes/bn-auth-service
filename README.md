# RESTful Auth Service

Access control solution backend service to provide authorization and authentication to your RESTful endpoints.
Useful when you want to host a solution to handle an access verification before they reach your features or other
microservices.

![project_logo.png](project_logo.png)

## Tech Stack

This project was developed using modern and mature technologies like:

- Maven 3.9 (Building Tool)
- Java JDK 25
- Spring Boot 4
- Spring Security
- Spring JPA
- PostgreSQL (Relational Database)
- Redis (for tokens invalidation when users logs out)
- Docker for containerization

## Prerequisites

As this project aims for those who wants to self-host an access control solution you have to have these tools installed
beforehand if you want to do some customization, make maintenance or even submit a contribution:

- Docker
- JDK 25
- Maven 3.9.11
- PostgreSQL 18.1
- Redis 8.2.4

## Features

- Register User
- Login
- Logout
- JWT (Tokens and Refresh Tokens)
- Role-Based Authorization
- PostgreSQL Database Integration (JPA, Hibernate)
- Password Recovery Flow
- Send e-mail verification
- 2FA with OTP code to e-mail

### Stateless

The project uses JSON Web Token (JWT) and the authentication/authorization are stateless.
When the user makes login the response body brings a ```token``` and ```refreshToken```.

## Usage

### Environment Variables

You might want to configure the environment variables accordingly to your case. Please make sure to export these
variables

| **Variable Name**                 | **Description**                                                                                                                                       | **Default Value** |
|-----------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------|
| APP_TIMEZONE                      | Defines the app timezone. It usually necessary when persisting data.                                                                                  | America/Sao_Paulo |
| POSTGRESQL_DB_URL                 | PostgreSQL database JDBC URL. If not informed, then system will use the container address 'pgserver'. Running outside Docker needs `jdbc:postgresql://localhost:5432/bnauth`. | jdbc:postgresql://pgserver:5432/bnauth |
| POSTGRESQL_DB_USER                | PostgreSQL database user.                                                                                                                             | bn                |
| POSTGRESQL_DB_PASSWORD            | PostgreSQL database password.                                                                                                                         | secret123         |
| SHOW_SQL                          | Set to true if you want to see SQL commands printed it out in logs                                                                                    | false             |
| REDIS_HOST                        | Redis server host. If not informed, then system will use the container address 'redis'. Running outside Docker needs `localhost`.                    | redis             |
| REDIS_PORT                        | Redis database port.                                                                                                                                  | 6379              |
| GOOGLE_CLIENT_ID                  | Your Key for Google OAuth2.                                                                                                                           | null              |
| GOOGLE_CLIENT_SECRET              | Your Secret Key for Google OAuth2.                                                                                                                    | null              |
| GITHUB_CLIENT_ID                  | Your Key for GitHub OAuth2.                                                                                                                           | null              |
| GITHUB_CLIENT_SECRET              | Your Secret Key for GitHub OAuth2.                                                                                                                    | null              |
| JWT_ISSUER                       | Value of the `iss` claim; tokens with a different issuer are rejected.                                                                                | bn-auth-service   |
| JWT_AUDIENCE                     | Value of the `aud` claim; tokens with a different audience are rejected.                                                                              | bn-api            |
| JWT_ALGORITHM                    | JWT signing algorithm: `RS256` or `ES256`.                                                                                                            | RS256             |
| JWT_PRIVATE_KEY_LOCATION          | PKCS#8 PEM private key (e.g. `file:/run/secrets/jwt-private.pem`). Unset = ephemeral key generated at startup (dev only).                           | (empty)           |
| JWT_PUBLIC_KEY_LOCATION           | X.509 PEM public key matching the private key; published at `GET /.well-known/jwks.json`.                                                             | (empty)           |
| JWT_ACCESS_TOKEN_EXPIRATION_TIME  | Configuration to set the token expiration time in milliseconds.                                                                                       | 900000            |
| JWT_REFRESH_TOKEN_EXPIRATION_TIME | Configuration to set the refresh token expiration time in milliseconds.                                                                               | 604800000         |

### Run in your hosted environment

If you have Docker and Docker Compose installed, simply run
```docker-compose up -d``` in the project folder so you can have the API up and running.

### Run from Maven or your IDE

Start only PostgreSQL and Redis, then point the app at them, because the defaults use the container names `pgserver`
and `redis`:

```bash
docker compose -f docker-compose-local.yaml up -d
```

```bash
POSTGRESQL_DB_URL=jdbc:postgresql://localhost:5432/bnauth REDIS_HOST=localhost mvn spring-boot:run
```

The tests do not need this: they start their own PostgreSQL and Redis with Testcontainers, so Docker only has to be
running.

## Installation

## Routes

All routes are prefixed with `/api/v1`. Routes marked **Public** need no token; all others require an
`Authorization: Bearer <token>` header.

### Registration

| **Method** | **Path**         | **Access** | **Description**                                              | **Body**                                  |
|------------|------------------|------------|--------------------------------------------------------------|-------------------------------------------|
| POST       | `/registrations` | Public     | Registers a new user and sends an e-mail verification token. | `{ "username", "email", "password" }`     |

### Authentication

| **Method** | **Path**                    | **Access** | **Description**                                                                         | **Body / Query**                      |
|------------|-----------------------------|------------|-----------------------------------------------------------------------------------------|---------------------------------------|
| POST       | `/auth/login`               | Public     | Logs in. Returns `token` and `refreshToken`, or a 2FA challenge if 2FA is enabled.      | `{ "username", "password" }`          |
| POST       | `/auth/refresh`             | Public     | Issues a new access token from a refresh token.                                         | `{ "refreshToken" }`                  |
| GET        | `/auth/me`                  | Token      | Returns the authenticated username and authorities.                                     |                                       |
| POST       | `/auth/logout`              | Token      | Invalidates the current token (blacklisted in Redis).                                   |                                       |
| POST       | `/auth/logout-all`          | Token      | Logs the user out from all devices.                                                     |                                       |

Access and refresh tokens are signed with the same key and carry the same `iss` and `aud`; only the `type` claim
(`access` or `refresh`) tells them apart. This service rejects refresh tokens used as Bearer tokens. Any other service
that verifies tokens with the public key from `GET /.well-known/jwks.json` must also require `type` to be `access`.

### E-mail verification

| **Method** | **Path**                    | **Access** | **Description**                                  | **Body / Query**     |
|------------|-----------------------------|------------|--------------------------------------------------|----------------------|
| GET        | `/auth/verify-email`        | Public     | Verifies an e-mail address using the sent token. | `?token=<token>`     |
| POST       | `/auth/resend-verification` | Public     | Resends the verification e-mail.                 | `{ "email" }`        |

### Two-factor authentication (2FA)

| **Method** | **Path**           | **Access** | **Description**                                                    | **Body**                      |
|------------|--------------------|------------|--------------------------------------------------------------------|-------------------------------|
| POST       | `/auth/toggle-2fa` | Token      | Enables or disables 2FA for the authenticated user.                | `{ "enable": true }`          |
| POST       | `/auth/verify-2fa` | Public     | Verifies the OTP sent by e-mail and completes login (returns tokens). | `{ "username", "otpCode" }` |
| POST       | `/auth/resend-2fa` | Public     | Resends the OTP code.                                              | `{ "username" }`              |

### Password recovery

| **Method** | **Path**                     | **Access** | **Description**                                         | **Body / Query**                  |
|------------|------------------------------|------------|---------------------------------------------------------|-----------------------------------|
| POST       | `/passwords/reset-requests`  | Public     | Requests a password reset e-mail.                       | `{ "email" }`                     |
| GET        | `/passwords/reset-tokens`    | Public     | Checks whether a reset token is valid.                  | `?token=<token>`                  |
| PUT        | `/passwords/reset-requests`  | Public     | Resets the password using a valid token.                | `{ "token", "newPassword" }`      |

### Posts (sample protected resource)

| **Method** | **Path**                | **Access**  | **Description**         |
|------------|-------------------------|-------------|-------------------------|
| GET        | `/posts`                | Token       | Lists posts.            |
| POST       | `/posts`                | `ROLE_USER` | Creates a post.         |
| DELETE     | `/posts/{id}`           | `ROLE_ADMIN`| Deletes a post.         |
| GET        | `/posts/admin/dashboard`| `ROLE_ADMIN`| Admin dashboard sample. |

A ready-to-import Postman collection of these routes is available separately (`bn-auth-service`, with the
`bn-auth-local` environment).
