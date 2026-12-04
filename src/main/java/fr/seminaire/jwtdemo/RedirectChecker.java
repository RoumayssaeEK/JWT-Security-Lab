package fr.seminaire.jwtdemo;

import java.util.Set;

public class RedirectChecker {
    private static final Set<String> ALLOWED = Set.of("https://app.fr/callback");

    // FAILLE : "https://app.fr.evil.com" passe le test
    public static boolean vulnerable(String uri) {
        return uri.startsWith("https://app.fr");
    }

    // CORRECTION : correspondance exacte avec une liste blanche
    public static boolean secure(String uri) {
        return ALLOWED.contains(uri);
    }
}