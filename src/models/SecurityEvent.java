package models;

public class SecurityEvent {
    public String type; // PHISHING, LOGIN, NETWORK
    public String entity; // IP or User
    public long timestamp;
    public String metadata;

    public SecurityEvent(String type, String entity, String metadata) {
        this.type = type;
        this.entity = entity;
        this.timestamp = System.currentTimeMillis();
        this.metadata = metadata;
    }
}
