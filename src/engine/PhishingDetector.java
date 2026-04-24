package engine;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

public class PhishingDetector {
    private AhoCorasickMatcher acMatcher;
    private static final int SCORE_THRESHOLD = 50;

    public PhishingDetector() {
        acMatcher = new AhoCorasickMatcher();
        loadPatterns();
        acMatcher.build();
    }

    private void loadPatterns() {
        try (BufferedReader br = new BufferedReader(new FileReader("data/phishing_patterns.txt"))) {
            String line;
            while ((line = br.readLine()) != null) {
                String[] parts = line.split(":");
                if (parts.length == 2) {
                    acMatcher.addWord(parts[0].trim(), Integer.parseInt(parts[1].trim()));
                }
            }
        } catch (IOException e) {
            System.out.println("Could not load phishing patterns: " + e.getMessage());
            // Fallbacks
            acMatcher.addWord("login", 30);
            acMatcher.addWord("secure", 20);
            acMatcher.addWord("banking", 40);
        }
    }

    // Kept for backward compatibility if called, but does nothing in pure algorithmic mode
    public void insert(String domain) {
        // Obsolete
    }

    public boolean isPhishing(String url) {
        Map<String, Integer> features = acMatcher.searchWithWeights(url.toLowerCase());
        int totalScore = 0;
        for (int weight : features.values()) {
            totalScore += weight;
        }
        return totalScore >= SCORE_THRESHOLD;
    }

    public List<String> analyzeUrlFeatures(String url) {
        Map<String, Integer> features = acMatcher.searchWithWeights(url.toLowerCase());
        return new ArrayList<>(features.keySet());
    }
}
