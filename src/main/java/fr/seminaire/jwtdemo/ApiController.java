package fr.seminaire.jwtdemo;

import com.auth0.jwt.interfaces.DecodedJWT;
import java.util.function.Function;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
public class ApiController {
    private final JwtService jwt = new JwtService();

    @PostMapping("/login")
    public String login(@RequestParam String user) {
        return jwt.createToken(user, user.equals("admin") ? "ADMIN" : "USER");
    }

    @GetMapping("/vulnerable/admin")
    public ResponseEntity<String> vulnerableAdmin(@RequestHeader("Authorization") String h) {
        return admin(h, jwt::validateVulnerable1);
    }

    @GetMapping("/secure/admin")
    public ResponseEntity<String> secureAdmin(@RequestHeader("Authorization") String h) {
        return admin(h, jwt::validateSecure);
    }

    private ResponseEntity<String> admin(String header, Function<String, DecodedJWT> validator) {
        try {
            DecodedJWT t = validator.apply(header.replace("Bearer ", ""));
            if (!"ADMIN".equals(t.getClaim("role").asString())) {
                return ResponseEntity.status(403).body("Interdit");
            }
            return ResponseEntity.ok("Bienvenue admin " + t.getSubject());
        } catch (Exception e) {
            return ResponseEntity.status(401).body("Jeton invalide");
        }
    }
}