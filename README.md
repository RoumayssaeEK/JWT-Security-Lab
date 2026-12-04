# JWT Security Lab

JWT Security Lab is a small Spring Boot application that demonstrates how JSON Web Tokens are created and validated. It places intentionally vulnerable validation examples alongside a stricter implementation so their behavior can be compared through the API and automated tests.

## What the project demonstrates

- Creating short-lived HMAC-signed JWTs containing a subject, role, issuer, audience, and expiration.
- Comparing decoding without signature verification, signature verification alone, and validation that also requires expected claims.
- Protecting an admin endpoint by checking the role in a validated token.
- Comparing a prefix-based redirect URL check with exact matching against an allowlist.

The vulnerable implementations are deliberate examples used to study differences in validation behavior.

## API

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/login?user=alice` | Creates a JWT. The username `admin` receives the `ADMIN` role; other usernames receive `USER`. |
| `GET` | `/vulnerable/admin` | Demonstrates an admin endpoint using decode-only token handling. |
| `GET` | `/secure/admin` | Requires a valid signature, expected issuer and audience, expiration, subject, and `ADMIN` role. |

Both admin endpoints accept the JWT in an `Authorization: Bearer <token>` header. `RedirectChecker` contains the redirect URL examples, which are covered by the test suite.

## Requirements

- Java 17 or later
- Maven, or the included Maven Wrapper

## Run locally

On Windows:

```powershell
.\mvnw.cmd spring-boot:run
```

On macOS or Linux:

```sh
./mvnw spring-boot:run
```

The application starts at `http://localhost:8080`.

## Run tests

On Windows:

```powershell
.\mvnw.cmd test
```

On macOS or Linux:

```sh
./mvnw test
```

The tests cover JWT signatures and claims, expiration handling, the validation examples, and redirect URL matching.

## Project structure

- `ApiController` exposes the login and admin endpoints.
- `JwtService` creates tokens and implements the validation examples.
- `RedirectChecker` compares redirect URL validation strategies.
- `JwtSecurityTest` verifies the JWT and redirect behavior.
