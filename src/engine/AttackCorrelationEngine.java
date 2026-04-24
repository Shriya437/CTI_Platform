package engine;

import models.SecurityEvent;
import models.Alert;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Arrays;

public class AttackCorrelationEngine {
    private Map<String, List<SecurityEvent>> entityEvents;
    private final long TIME_WINDOW_MS = 2 * 60 * 1000; // 2 minutes window per refinement

    public AttackCorrelationEngine() {
        entityEvents = new HashMap<>();
    }

    public Alert addEventAndCorrelate(SecurityEvent event) {
        entityEvents.putIfAbsent(event.entity, new ArrayList<>());
        List<SecurityEvent> events = entityEvents.get(event.entity);
        events.add(event);

        // Remove old events
        long currentTime = System.currentTimeMillis();
        events.removeIf(e -> currentTime - e.timestamp > TIME_WINDOW_MS);

        return evaluateCorrelation(event.entity, events);
    }

    private Alert evaluateCorrelation(String entity, List<SecurityEvent> events) {
        boolean hasPhishing = false;
        int loginAnomalies = 0;
        boolean hasNetwork = false;

        for (SecurityEvent e : events) {
            if ("PHISHING".equals(e.type)) hasPhishing = true;
            if ("LOGIN".equals(e.type)) loginAnomalies++;
            if ("NETWORK".equals(e.type)) hasNetwork = true;
        }

        if (hasPhishing && loginAnomalies >= 3 && hasNetwork) {
            events.clear();

            List<String> steps = Arrays.asList(
                "Step 1: Suspicious URL detected",
                "Step 2: Same entity attempted multiple anomalous logins (" + loginAnomalies + " events)",
                "Step 3: Network traversal or structural limit breached",
                "Conclusion: Multi-stage coordinated attack chain identified"
            );
            return new Alert("Multi-stage coordinated attack detected for entity: " + entity, 150, "NETWORK", steps);
        }
        return null;
    }

    public void reset() {
        entityEvents.clear();
    }
}
