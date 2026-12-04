package fr.seminaire.jwtdemo;

import static org.junit.jupiter.api.Assertions.*;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.exceptions.JWTVerificationException;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import org.junit.jupiter.api.Test;

class JwtSecurityTest {
    JwtService svc = new JwtService();

    // Fabrique un jeton signé avec le bon secret
    String token(String iss, String aud, Date exp) {
        var b = JWT.create().withIssuer(iss).withAudience(aud)
                .withSubject("hacker").withClaim("role", "ADMIN");
        if (exp != null) b.withExpiresAt(exp);
        return b.sign(Algorithm.HMAC256(JwtService.SECRET));
    }

    Date in(long seconds) { return Date.from(Instant.now().plusSeconds(seconds)); }

    @Test
    void jetonValideAccepte() {
        String t = svc.createToken("alice", "USER");
        assertDoesNotThrow(() -> svc.validateSecure(t));
    }

    @Test
    void algNoneForge() {
        String forged = JWT.create().withSubject("hacker")
                .withClaim("role", "ADMIN").sign(Algorithm.none());
        // Vulnérable : accepté, l'attaquant est ADMIN
        assertEquals("ADMIN", svc.validateVulnerable1(forged).getClaim("role").asString());
        // Sécurisé : rejeté
        assertThrows(JWTVerificationException.class, () -> svc.validateSecure(forged));
    }

    @Test
    void mauvaiseSignature() {
        String t = JWT.create().withIssuer(JwtService.ISSUER).withAudience(JwtService.AUDIENCE)
                .withSubject("x").withExpiresAt(in(900))
                .sign(Algorithm.HMAC256("autre-secret"));
        assertThrows(JWTVerificationException.class, () -> svc.validateSecure(t));
    }

    @Test
    void mauvaisIssuer() {
        String t = token("https://evil.com", JwtService.AUDIENCE, in(900));
        assertDoesNotThrow(() -> svc.validateVulnerable2(t));          // accepté à tort
        assertThrows(JWTVerificationException.class, () -> svc.validateSecure(t));
    }

    @Test
    void mauvaiseAudience() {
        String t = token(JwtService.ISSUER, "autre-api", in(900));
        assertDoesNotThrow(() -> svc.validateVulnerable2(t));          // accepté à tort
        assertThrows(JWTVerificationException.class, () -> svc.validateSecure(t));
    }

    @Test
    void jetonSansExpiration() {
        String t = token(JwtService.ISSUER, JwtService.AUDIENCE, null);
        assertDoesNotThrow(() -> svc.validateVulnerable2(t));          // valable pour toujours
        assertThrows(JWTVerificationException.class, () -> svc.validateSecure(t));
    }

    @Test
    void jetonExpire() {
        String t = token(JwtService.ISSUER, JwtService.AUDIENCE, in(-60));
        assertThrows(JWTVerificationException.class, () -> svc.validateSecure(t));
    }

    @Test
    void secretFaibleBruteForce() {
        String t = JWT.create().withSubject("admin").sign(Algorithm.HMAC256("secret"));
        String found = null;
        for (String w : List.of("123456", "password", "admin", "secret")) {
            try {
                JWT.require(Algorithm.HMAC256(w)).build().verify(t);
                found = w;
                break;
            } catch (JWTVerificationException ignored) { }
        }
        assertEquals("secret", found); // l'attaquant retrouve le secret et peut forger des jetons
    }

    @Test
    void redirectUri() {
        String evil = "https://app.fr.evil.com/callback";
        assertTrue(RedirectChecker.vulnerable(evil));   // accepté à tort
        assertFalse(RedirectChecker.secure(evil));      // rejeté
        assertTrue(RedirectChecker.secure("https://app.fr/callback"));
    }
}