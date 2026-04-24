package engine;

import java.util.HashSet;
import java.util.List;
import java.util.Arrays;
import java.util.ArrayList;

import models.Alert;
import models.SecurityEvent;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;

public class ThreatEngine {
    public AuthSystem authSystem;
    public PhishingDetector phishingDetector;
    public LoginMonitor loginMonitor;
    public AttackPathPredictor attackPathPredictor;
    public RiskEvaluator riskEvaluator;
    public IPReputationManager ipReputationManager;
    public AttackCorrelationEngine correlationEngine;

    private HashSet<String> blockedIps; // For the Kill Switch feature
    public BloomFilter bloomFilter;

    public ThreatEngine() {
        authSystem = new AuthSystem();
        phishingDetector = new PhishingDetector();
        loginMonitor = new LoginMonitor();
        attackPathPredictor = new AttackPathPredictor();
        riskEvaluator = new RiskEvaluator();
        blockedIps = new HashSet<>();
        bloomFilter = new BloomFilter(10000, new int[]{7, 11, 13, 17, 19});
        ipReputationManager = new IPReputationManager();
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
                "Matched domain against dynamic algorithmic thresholds",
                "Identified domain as confirmed malicious"
            );
            Alert alert = new Alert("User '" + user + "' visited known phishing site: " + url, 85, "PHISHING", steps);
            riskEvaluator.addAlert(alert);

            Alert correlated = correlationEngine.addEventAndCorrelate(new SecurityEvent("PHISHING", user, url));
            if (correlated != null) riskEvaluator.addAlert(correlated);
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
        
        // Add LOGIN event to correlator (using IP as entity for now, or unified if IP map available)
        Alert checkLoginCorrelated = correlationEngine.addEventAndCorrelate(new SecurityEvent("LOGIN", ip, success ? "success" : "failed"));
        if (checkLoginCorrelated != null) riskEvaluator.addAlert(checkLoginCorrelated);

        if (isBruteForce) {
            int baseRisk = ipReputationManager.calculateBaseRisk(ip);
            int freqImpact = loginMonitor.getEstimatedTotalAttempts(ip) * 2;
            int riskScore = baseRisk + freqImpact + 20;

            List<String> steps1 = Arrays.asList(
                "IP reputation evaluated as " + ipReputationManager.getReputation(ip),
                "Tracking high anomaly in login failures (sliding window + freq)",
                "Strict sliding window threshold of 5 attempts within 5 mins exceeded",
                "Computed dynamic risk score combining base + impacts: " + riskScore
            );
            Alert alert = new Alert("Anomaly detected from IP: " + ip, Math.min(riskScore, 100), "LOGIN", steps1);
            riskEvaluator.addAlert(alert);
            
            // Trigger kill switch
            blockedIps.add(ip);
            bloomFilter.add(ip);
            
            Alert checkNetworkCorrelated = correlationEngine.addEventAndCorrelate(new SecurityEvent("NETWORK", ip, "KILL_SWITCH"));
            if (checkNetworkCorrelated != null) riskEvaluator.addAlert(checkNetworkCorrelated);

            List<String> steps2 = Arrays.asList(
                "IP marker explicitly updated to malicious state",
                "Network Kill Switch automatically activated",
                "IP hash injected into Bloom Filter for immediate rejection"
            );
            Alert killSwitchAlert = new Alert("KILL SWITCH ACTIVATED: Blocked IP " + ip, 100, "NETWORK", steps2);
            riskEvaluator.addAlert(killSwitchAlert);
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
