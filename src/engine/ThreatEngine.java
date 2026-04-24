package engine;

import java.util.HashSet;
import java.util.List;
import java.util.Arrays;
import java.util.ArrayList;
import models.Alert;
import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;

public class ThreatEngine {
    public AuthSystem authSystem;
    public PhishingDetector phishingDetector;
    public LoginMonitor loginMonitor;
    public AttackPathPredictor attackPathPredictor;
    public RiskEvaluator riskEvaluator;

    private HashSet<String> blockedIps; // For the Kill Switch feature
    public BloomFilter bloomFilter;
    public AttackCorrelationEngine correlationEngine;

    public ThreatEngine() {
        authSystem = new AuthSystem();
        phishingDetector = new PhishingDetector();
        loginMonitor = new LoginMonitor();
        attackPathPredictor = new AttackPathPredictor();
        riskEvaluator = new RiskEvaluator();
        blockedIps = new HashSet<>();
        bloomFilter = new BloomFilter(10000, new int[]{7, 11, 13, 17, 19});
        correlationEngine = new AttackCorrelationEngine();
        
        loadInitialData();
    }

    private void loadInitialData() {
        // Load bad domains
        try (BufferedReader br = new BufferedReader(new FileReader("data/bad_domains.txt"))) {
            String line;
            while ((line = br.readLine()) != null) {
                phishingDetector.insert(line.trim());
            }
        } catch (IOException e) {
            System.out.println("Could not load bad domains: " + e.getMessage());
            // Fallback
            phishingDetector.insert("badsite.com");
            phishingDetector.insert("malicious-login.net");
            phishingDetector.insert("update-paypal-now.org");
        }

        // Load network topology
        try (BufferedReader br = new BufferedReader(new FileReader("data/network_topology.csv"))) {
            String line;
            br.readLine(); // skip header
            while ((line = br.readLine()) != null) {
                String[] parts = line.split(",");
                if (parts.length == 3) {
                    attackPathPredictor.addEdge(parts[0].trim(), parts[1].trim(), Integer.parseInt(parts[2].trim()));
                }
            }
        } catch (IOException e) {
            System.out.println("Could not load network topology: " + e.getMessage());
            // Fallback network
            attackPathPredictor.addEdge("Internet", "Firewall", 1);
            attackPathPredictor.addEdge("Firewall", "Web_Server", 2);
            attackPathPredictor.addEdge("Web_Server", "App_Server", 3);
            attackPathPredictor.addEdge("App_Server", "Database", 5);
        }
    }

    public void processUrlRequest(String url, String user) {
        if (phishingDetector.isPhishing(url)) {
            List<String> steps = Arrays.asList(
                "Extracted domain from user request",
                "Matched domain against strict phishing signatures",
                "Identified domain as confirmed malicious"
            );
            Alert alert = new Alert("User '" + user + "' visited known phishing site: " + url, 85, "PHISHING", steps);
            riskEvaluator.addAlert(alert);

            // Correlation: record phishing event — entity key is the user/IP string passed in
            boolean chainDetected = correlationEngine.recordEvent(user, "PHISHING");
            if (chainDetected) {
                List<String> cSteps = Arrays.asList(
                    "Step 1: Suspicious URL activity recorded for entity",
                    "Step 2: Multiple login anomalies observed from same entity",
                    "Step 3: Network-level action detected",
                    "Conclusion: Multi-stage coordinated attack identified"
                );
                riskEvaluator.addAlert(new Alert(
                    "Multi-stage coordinated attack detected for entity: " + user,
                    150, "NETWORK", cSteps));
            }
        }
    }

    public boolean checkFastBlockedIps(String ip) {
        // Fast test with BloomFilter, fallback to HashSet verification
        if (!bloomFilter.mightContain(ip)) return false;
        return blockedIps.contains(ip);
    }

    public void processLoginAttempt(String ip, boolean success) {
        // Kill Switch check
        if (checkFastBlockedIps(ip)) {
            System.out.println("Dropped packet from blocked IP: " + ip);
            return;
        }

        boolean isBruteForce = loginMonitor.logAttempt(ip, success, System.currentTimeMillis());
        if (isBruteForce) {
            List<String> steps1 = Arrays.asList(
                "Tracking high anomaly in login failures",
                "Strict sliding window threshold of 5 attempts within 5 mins exceeded"
            );
            Alert alert = new Alert("Brute force detected from IP: " + ip, 95, "LOGIN", steps1);
            riskEvaluator.addAlert(alert);

            // Correlation: record login anomaly
            correlationEngine.recordEvent(ip, "LOGIN");

            // Trigger kill switch
            blockedIps.add(ip);
            bloomFilter.add(ip);

            List<String> steps2 = Arrays.asList(
                "IP marker updated to malicious state",
                "Network Kill Switch automatically activated",
                "IP hash injected into Bloom Filter for immediate rejection"
            );
            Alert killSwitchAlert = new Alert("KILL SWITCH ACTIVATED: Blocked IP " + ip, 100, "NETWORK", steps2);
            riskEvaluator.addAlert(killSwitchAlert);

            // Correlation: record network-level action; check for full chain
            boolean chainDetected = correlationEngine.recordEvent(ip, "NETWORK");
            if (chainDetected) {
                List<String> cSteps = Arrays.asList(
                    "Step 1: Suspicious URL activity recorded for entity",
                    "Step 2: Multiple login anomalies observed from same entity",
                    "Step 3: Network-level action detected",
                    "Conclusion: Multi-stage coordinated attack identified"
                );
                riskEvaluator.addAlert(new Alert(
                    "Multi-stage coordinated attack detected for entity: " + ip,
                    150, "NETWORK", cSteps));
            }
        }
    }

    // Returns a summary string
    public String getAttackPathSummary(String breachedNode) {
        List<Alert> top = riskEvaluator.getTopAlerts(1);
        int topSev = top.isEmpty() ? 0 : top.get(0).severity;
        int blastRadius = attackPathPredictor.calculateBlastRadiusPercentage(breachedNode, topSev);
        int timeToDb = attackPathPredictor.timeToCompromise(breachedNode, "Database");
        
        return "Breached Node: " + breachedNode + " | Blast Radius: " + blastRadius + "% of network | Time-to-Compromise 'Database': " + (timeToDb == -1 ? "Unreachable" : timeToDb + " units");
    }
    
    public HashSet<String> getBlockedIps() {
        return blockedIps;
    }

    public void resetSystem() {
        loginMonitor.reset();
        riskEvaluator.clearAlerts();
        blockedIps.clear();
        bloomFilter = new BloomFilter(10000, new int[]{7, 11, 13, 17, 19});
        correlationEngine.reset();
    }
}
