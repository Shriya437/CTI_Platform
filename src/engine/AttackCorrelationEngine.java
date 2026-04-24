package engine;

import models.SecurityEvent;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Detects multi-stage attack chains by correlating SecurityEvents
 * for the same entity within a rolling time window.
 *
 * Correlation rule:
 *   Same entity must have produced events in the sequence
 *     PHISHING -> LOGIN -> NETWORK
 *   where all three events fall within TIME_WINDOW_MS of each other.
 *
 * The engine keeps only the last MAX_HISTORY events per entity to
 * ensure bounded memory.
 */
public class AttackCorrelationEngine {

    // ----------------------------------------------------------
    // Configuration (data-driven thresholds, not hardcoded logic)
    // ----------------------------------------------------------
    private static final long TIME_WINDOW_MS = 5 * 60 * 1000L; // 5 minutes
    private static final int  MAX_HISTORY    = 20;              // per entity

    // entity -> ordered list of recent events (oldest first)
    private final Map<String, List<SecurityEvent>> eventHistory = new LinkedHashMap<>();

    // ----------------------------------------------------------
    // Public API
    // ----------------------------------------------------------

    /**
     * Record a new security event for the given entity and check whether
     * a complete PHISHING->LOGIN->NETWORK chain now exists within the window.
     *
     * @param entity  IP address or username identifying the source
     * @param type    "PHISHING", "LOGIN", or "NETWORK"
     * @return  true  if a correlated multi-stage attack is detected
     */
    public boolean recordEvent(String entity, String type) {
        eventHistory.putIfAbsent(entity, new ArrayList<>());
        List<SecurityEvent> history = eventHistory.get(entity);

        history.add(new SecurityEvent(entity, type));

        // Trim oldest events beyond cap
        while (history.size() > MAX_HISTORY) {
            history.remove(0);
        }

        return isAttackChainDetected(history);
    }

    /**
     * Returns all entities that currently have a full, windowvalid attack chain.
     * Used by SimpleServer to build the correlationData API field.
     */
    public List<CorrelatedEntity> getActiveChains() {
        List<CorrelatedEntity> result = new ArrayList<>();
        for (Map.Entry<String, List<SecurityEvent>> entry : eventHistory.entrySet()) {
            List<SecurityEvent> windowEvents = recentEvents(entry.getValue());
            List<String> chain = buildChain(windowEvents);
            if (chain.size() >= 2) { // show partial chains too (at least 2 stages)
                result.add(new CorrelatedEntity(entry.getKey(), chain));
            }
        }
        return result;
    }

    /** Clears all stored event history (called on system reset). */
    public void reset() {
        eventHistory.clear();
    }

    // ----------------------------------------------------------
    // Internal helpers
    // ----------------------------------------------------------

    private boolean isAttackChainDetected(List<SecurityEvent> history) {
        List<SecurityEvent> window = recentEvents(history);
        boolean hasPhishing = false;
        boolean hasLogin    = false;
        boolean hasNetwork  = false;
        // Walk in chronological order to enforce sequence
        for (SecurityEvent e : window) {
            if ("PHISHING".equals(e.type))              hasPhishing = true;
            if ("LOGIN".equals(e.type) && hasPhishing)  hasLogin    = true;
            if ("NETWORK".equals(e.type) && hasLogin)   hasNetwork  = true;
        }
        return hasPhishing && hasLogin && hasNetwork;
    }

    private List<SecurityEvent> recentEvents(List<SecurityEvent> history) {
        long cutoff = System.currentTimeMillis() - TIME_WINDOW_MS;
        List<SecurityEvent> recent = new ArrayList<>();
        for (SecurityEvent e : history) {
            if (e.timestamp >= cutoff) recent.add(e);
        }
        return recent;
    }

    /** Returns distinct event types seen in order for UI display. */
    private List<String> buildChain(List<SecurityEvent> window) {
        List<String> chain = new ArrayList<>();
        for (SecurityEvent e : window) {
            if (!chain.contains(e.type)) chain.add(e.type);
        }
        return chain;
    }

    // ----------------------------------------------------------
    // Simple DTO for the API
    // ----------------------------------------------------------

    /** Represents one entity's detected attack chain for JSON serialisation. */
    public static class CorrelatedEntity {
        public final String entity;
        public final List<String> chain;

        public CorrelatedEntity(String entity, List<String> chain) {
            this.entity = entity;
            this.chain  = Collections.unmodifiableList(new ArrayList<>(chain));
        }
    }
}
