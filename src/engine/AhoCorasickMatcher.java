package engine;

import java.util.*;

/**
 * Aho-Corasick multi-pattern string matching automaton.
 *
 * Each pattern is associated with an integer weight so callers can compute
 * a cumulative suspicion score rather than a simple match count.
 * The automaton is built once with build() after all patterns are inserted.
 */
public class AhoCorasickMatcher {

    // ── Internal automaton node ───────────────────────────────────────────────
    private static class Node {
        final Map<Character, Node> children = new HashMap<>();
        Node fail = null;
        // Patterns (and their weights) that end at this node (after fail-link collapsing)
        final Map<String, Integer> output = new HashMap<>();
    }

    private final Node root = new Node();
    /** Master weight table – also used as the pattern registry. */
    private final Map<String, Integer> patternWeights = new LinkedHashMap<>();

    // ── Construction ──────────────────────────────────────────────────────────

    /**
     * Register a pattern with an associated suspicion weight.
     * Must be called BEFORE build().
     */
    public void addWord(String word, int weight) {
        if (word == null || word.isEmpty()) return;
        patternWeights.put(word, weight);

        Node curr = root;
        for (char c : word.toCharArray()) {
            curr.children.putIfAbsent(c, new Node());
            curr = curr.children.get(c);
        }
        curr.output.put(word, weight);
    }

    /**
     * Build failure links (BFS) after all patterns have been added.
     * Must be called exactly once before any search.
     */
    public void build() {
        Queue<Node> queue = new LinkedList<>();

        // Depth-1 nodes fail back to root
        for (Node child : root.children.values()) {
            child.fail = root;
            queue.add(child);
        }

        while (!queue.isEmpty()) {
            Node curr = queue.poll();
            for (Map.Entry<Character, Node> e : curr.children.entrySet()) {
                char c = e.getKey();
                Node child = e.getValue();

                // Walk up fail links to find the longest proper suffix with a transition on c
                Node failState = curr.fail;
                while (failState != null && !failState.children.containsKey(c)) {
                    failState = failState.fail;
                }
                child.fail = (failState == null) ? root : failState.children.get(c);
                if (child.fail == child) child.fail = root; // safety: avoid self-loop at root level

                // Merge output of fail state (dictionary suffix links)
                child.output.putAll(child.fail.output);

                queue.add(child);
            }
        }
    }

    // ── Searching ─────────────────────────────────────────────────────────────

    /**
     * Run the automaton over {@code text} and return every matched pattern
     * together with its weight.  All occurrences are reported; duplicates are
     * de-duplicated automatically (a pattern matched multiple times is counted once).
     *
     * @param text  the string to search (caller should lower-case if needed)
     * @return map of matchedPattern → weight (never null, may be empty)
     */
    public Map<String, Integer> searchWithWeights(String text) {
        Map<String, Integer> result = new LinkedHashMap<>();
        if (text == null || text.isEmpty()) return result;

        Node curr = root;
        for (char c : text.toCharArray()) {
            // Follow fail links until we find a transition or reach root
            while (curr != root && !curr.children.containsKey(c)) {
                curr = curr.fail;
            }
            if (curr.children.containsKey(c)) {
                curr = curr.children.get(c);
            }
            // Collect all patterns ending here (via output / dictionary links)
            result.putAll(curr.output);
        }
        return result;
    }

    // ── Convenience ───────────────────────────────────────────────────────────

    /** Total number of registered patterns. */
    public int patternCount() {
        return patternWeights.size();
    }
}
