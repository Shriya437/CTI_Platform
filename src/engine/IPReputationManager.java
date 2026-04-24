package engine;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.util.HashSet;
import java.util.Set;

public class IPReputationManager {
    private Set<String> knownMaliciousIps;

    public IPReputationManager() {
        knownMaliciousIps = new HashSet<>();
        loadIps();
    }

    private void loadIps() {
        try (BufferedReader br = new BufferedReader(new FileReader("data/malicious_ips.txt"))) {
            String line;
            while ((line = br.readLine()) != null) {
                knownMaliciousIps.add(line.trim());
            }
        } catch (IOException e) {
            System.out.println("Could not load malicious IPs: " + e.getMessage());
            knownMaliciousIps.add("10.0.0.99");
        }
    }

    public String getReputation(String ip) {
        if (knownMaliciousIps.contains(ip)) {
            return "HIGH";
        }
        return "MEDIUM";
    }

    public int calculateBaseRisk(String ip) {
        return "HIGH".equals(getReputation(ip)) ? 50 : 20;
    }
}
