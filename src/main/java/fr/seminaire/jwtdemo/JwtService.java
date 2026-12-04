package fr.seminaire.jwtdemo;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;
import java.time.Instant;
import java.util.Date;

public class JwtService {
    public static final String SECRET = "un-secret-long-et-aleatoire-d-au-moins-32-caracteres";
    public static final String ISSUER = "https://auth.monapp.fr";
    public static final String AUDIENCE = "mon-api";

    private final Algorithm alg = Algorithm.HMAC256(SECRET);

    public String createToken(String user, String role) {
        return JWT.create()
                .withIssuer(ISSUER)
                .withAudience(AUDIENCE)
                .withSubject(user)
                .withClaim("role", role)
                .withExpiresAt(Date.from(Instant.now().plusSeconds(900)))
                .sign(alg);
    }

    // FAILLE 1 : la signature n'est jamais vérifiée (décodage seulement)
    public DecodedJWT validateVulnerable1(String token) {
        return JWT.decode(token);
    }

    // FAILLE 2 : signature vérifiée, mais ni iss, ni aud, ni exp obligatoire
    public DecodedJWT validateVulnerable2(String token) {
        return JWT.require(alg).build().verify(token);
    }

    // VERSION SÉCURISÉE : algorithme imposé, signature, iss, aud, exp et sub obligatoires
    public DecodedJWT validateSecure(String token) {
        return JWT.require(alg)
                .withIssuer(ISSUER)
                .withAudience(AUDIENCE)
                .withClaimPresence("exp")
                .withClaimPresence("sub")
                .build()
                .verify(token);
    }
}