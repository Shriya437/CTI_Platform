package models;

import java.util.List;
import java.util.ArrayList;

public class Alert implements Comparable<Alert> {
    public String message;
    public int severity; // 0 to 100
    public long timestamp;
    public String level; // CRITICAL, HIGH, MEDIUM, LOW
    
    // NEW FIELDS for Explainability
    public String type; // PHISHING, LOGIN, NETWORK, SYSTEM
    public List<String> explanationSteps;

    public Alert(String message, int severity) {
        this(message, severity, "SYSTEM", new ArrayList<>());
    }

    public Alert(String message, int severity, String type, List<String> explanationSteps) {
        this.message = message;
        this.severity = severity;
        this.timestamp = System.currentTimeMillis();
        this.type = type;
        
        // Explainability Consistency: minimum 2 explanation steps
        if (explanationSteps == null || explanationSteps.isEmpty()) {
            this.explanationSteps = new ArrayList<>();
            this.explanationSteps.add("System operating under normal conditions");
            this.explanationSteps.add("No specific trigger events recorded");
        } else if (explanationSteps.size() == 1) {
            this.explanationSteps = new ArrayList<>(explanationSteps);
            this.explanationSteps.add("Additional detail not provided");
        } else {
            this.explanationSteps = new ArrayList<>(explanationSteps);
        }
        
        if (severity >= 80) this.level = "CRITICAL";
        else if (severity >= 60) this.level = "HIGH";
        else if (severity >= 40) this.level = "MEDIUM";
        else this.level = "LOW";
    }

    @Override
    public int compareTo(Alert other) {
        // Higher severity first
        return Integer.compare(other.severity, this.severity);
    }
    
    @Override
    public String toString() {
        return "[" + level + " | " + severity + "] " + message;
    }
}
