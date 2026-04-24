package engine;

import models.Alert;
import java.util.PriorityQueue;
import java.util.ArrayList;
import java.util.List;

public class RiskEvaluator {
    // PriorityQueue to always keep the highest severity alert at the top
    private PriorityQueue<Alert> alertQueue;

    public RiskEvaluator() {
        alertQueue = new PriorityQueue<>();
    }

    public void addAlert(Alert alert) {
        alertQueue.add(alert);
    }

    public List<Alert> getTopAlerts(int limit) {
        List<Alert> topAlerts = new ArrayList<>();
        PriorityQueue<Alert> tempQueue = new PriorityQueue<>(alertQueue);
        
        int count = 0;
        while (!tempQueue.isEmpty() && count < limit) {
            topAlerts.add(tempQueue.poll());
            count++;
        }
        return topAlerts;
    }
    
    public void clearAlerts() {
        alertQueue.clear();
    }
    
    public int calculateSystemRiskScore() {
        int totalScore = 0;
        for (Alert alert : alertQueue) {
            totalScore += alert.severity;
        }
        return totalScore;
    }

    public String getRiskBreakdown() {
        int phishing = 0;
        int login = 0;
        int network = 0;
        int system = 0;
        int totalScore = calculateSystemRiskScore();

        if (totalScore == 0) return "{\"phishing\": \"0 (0%)\", \"login\": \"0 (0%)\", \"network\": \"0 (0%)\"}";

        for (Alert alert : alertQueue) {
            if ("PHISHING".equals(alert.type)) phishing += alert.severity;
            else if ("LOGIN".equals(alert.type)) login += alert.severity;
            else if ("NETWORK".equals(alert.type)) network += alert.severity;
            else system += alert.severity;
        }

        int pPct = (int)Math.round((phishing * 100.0) / totalScore);
        int lPct = (int)Math.round((login * 100.0) / totalScore);
        int nPct = (int)Math.round((network * 100.0) / totalScore);

        return String.format("{\"phishing\": \"%d (%d%%)\", \"login\": \"%d (%d%%)\", \"network\": \"%d (%d%%)\"}",
                phishing, pPct, login, lPct, network, nPct);
    }
}
