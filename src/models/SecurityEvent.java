package models;

/**
 * A lightweight record of a single security event tied to an entity.
 * Immutable by design — fields are set once at construction.
 */
public class SecurityEvent {
    public final String entity;    // IP address or username
    public final String type;      // "PHISHING", "LOGIN", "NETWORK"
    public final long timestamp;   // System.currentTimeMillis() at creation

    public SecurityEvent(String entity, String type) {
        this.entity    = entity;
        this.type      = type;
        this.timestamp = System.currentTimeMillis();
    }

    @Override
    public String toString() {
        return "[" + type + " @ " + entity + "]";
    }
}
