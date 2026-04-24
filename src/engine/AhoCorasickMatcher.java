package engine;

import java.util.*;

public class AhoCorasickMatcher {
    static class Node {
        Map<Character, Node> children = new HashMap<>();
        Node fail;
        List<String> words = new ArrayList<>();
    }

    private Node root = new Node();
    private Map<String, Integer> patternWeights = new HashMap<>();

    public void addWord(String word, int weight) {
        Node curr = root;
        for (char c : word.toCharArray()) {
            curr.children.putIfAbsent(c, new Node());
            curr = curr.children.get(c);
        }
        curr.words.add(word);
        patternWeights.put(word, weight);
    }

    public void build() {
        Queue<Node> queue = new LinkedList<>();
        for (Node child : root.children.values()) {
            child.fail = root;
            queue.add(child);
        }

        while (!queue.isEmpty()) {
            Node curr = queue.poll();
            for (Map.Entry<Character, Node> entry : curr.children.entrySet()) {
                char c = entry.getKey();
                Node child = entry.getValue();
                Node failContext = curr.fail;
                while (failContext != null && !failContext.children.containsKey(c)) {
                    failContext = failContext.fail;
                }
                child.fail = failContext == null ? root : failContext.children.get(c);
                child.words.addAll(child.fail.words);
                queue.add(child);
            }
        }
    }

    public Map<String, Integer> searchWithWeights(String text) {
        Set<String> matches = new HashSet<>();
        Node curr = root;
        for (char c : text.toCharArray()) {
            while (curr != null && !curr.children.containsKey(c)) {
                curr = curr.fail;
            }
            if (curr == null) {
                curr = root;
                continue;
            }
            curr = curr.children.get(c);
            matches.addAll(curr.words);
        }
        
        Map<String, Integer> result = new HashMap<>();
        for (String match : matches) {
            result.put(match, patternWeights.getOrDefault(match, 0));
        }
        return result;
    }
}
