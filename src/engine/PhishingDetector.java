package engine;

import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Phishing detector backed entirely by the Aho-Corasick automaton.
 *
 * Decision rule (data-driven, no hardcoded domains):
 *   totalScore = sum of weights of all matched patterns
 *   isPhishing  = true when totalScore >= SCORE_THRESHOLD
 *
 * Patterns and their weights are loaded at startup from
 *   data/phishing_patterns.txt
 * Each line has the format:
 *   pattern:weight   e.g.   login:30
 */
public class PhishingDetector {

    private final AhoCorasickMatcher acMatcher;

    /**
     * Minimum cumulative weight required to classify a URL as phishing.
     * With the default weights (login=30, secure=20, banking=40 …) this means
     * at least two moderate-weight patterns must be present before a flag is raised.
     */
    private static final int SCORE_THRESHOLD = 50;

    // ── Construction ─────────────────────────────────────────────────────────

    public PhishingDetector() {
        acMatcher = new AhoCorasickMatcher();
        loadPatternsFromFile("data/phishing_patterns.txt");
        acMatcher.build();
        System.out.println("[PhishingDetector] Aho-Corasick automaton built with "
                + acMatcher.patternCount() + " patterns.");
    }

    private void loadPatternsFromFile(String path) {
        try (BufferedReader br = new BufferedReader(
                new InputStreamReader(new FileInputStream(path), StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                // Strip UTF-8 BOM if present (0xEF 0xBB 0xBF written by Windows tools)
                if (line.startsWith("\uFEFF")) line = line.substring(1);
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) continue;
                // Use limit=2 so a URL containing ':' doesn't break parsing
                String[] parts = line.split(":", 2);
                if (parts.length == 2) {
                    String pattern = parts[0].trim().toLowerCase();
                    String cleaned = parts[1].trim().replaceAll("[^0-9]", "");
                    if (pattern.isEmpty() || cleaned.isEmpty()) continue;
                    int weight = Integer.parseInt(cleaned);
                    acMatcher.addWord(pattern, weight);
                    System.out.println("[PhishingDetector]   Added pattern: '" + pattern + "' weight=" + weight);
                }
            }
            System.out.println("[PhishingDetector] Loaded " + acMatcher.patternCount() + " patterns from " + path);
        } catch (IOException e) {
            System.out.println("[PhishingDetector] Could not read " + path
                    + " – using built-in fallback patterns.");
            // Fallback: sensible defaults so the system still works without the file
            acMatcher.addWord("login",   30);
            acMatcher.addWord("secure",  20);
            acMatcher.addWord("verify",  20);
            acMatcher.addWord("update",  15);
            acMatcher.addWord("account", 20);
            acMatcher.addWord("billing", 25);
            acMatcher.addWord("banking", 40);
            acMatcher.addWord("paypal",  40);
            acMatcher.addWord("auth",    20);
            acMatcher.addWord("support", 10);
        }
    }

    // ── Public API ────────────────────────────────────────────────────────────

    /**
     * Kept for backward-compatibility – no longer used for detection.
     * Full-domain black-listing is intentionally removed; all detection
     * is now purely pattern-score based.
     */
    public void insert(String domain) {
        // intentionally no-op: full-domain matching is replaced by Aho-Corasick scoring
    }

    /**
     * Returns true if the URL's cumulative pattern score reaches the threshold.
     * The full raw URL string (lowercased) is searched – sub-domains, paths and
     * query strings all contribute, which correctly flags URLs like
     *   http://secure-verify.evildomain.ru/account/update
     */
    public boolean isPhishing(String url) {
        if (url == null || url.isEmpty()) return false;
        Map<String, Integer> matches = acMatcher.searchWithWeights(url.toLowerCase());
        int totalScore = matches.values().stream().mapToInt(Integer::intValue).sum();
        return totalScore >= SCORE_THRESHOLD;
    }

    /**
     * Returns the list of matched suspicious keywords for UI display.
     * All matched pattern names are returned (no cap); the caller may
     * truncate for display purposes.
     */
    public List<String> analyzeUrlFeatures(String url) {
        if (url == null || url.isEmpty()) return new ArrayList<>();
        Map<String, Integer> matches = acMatcher.searchWithWeights(url.toLowerCase());
        return new ArrayList<>(matches.keySet());
    }
}
