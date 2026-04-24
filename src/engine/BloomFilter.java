package engine;

import java.util.BitSet;

public class BloomFilter {
    private final BitSet bitset;
    private final int size;
    private final int[] seeds;

    public BloomFilter(int size, int[] seeds) {
        this.size = size;
        this.bitset = new BitSet(size);
        this.seeds = seeds;
    }

    private int hash(String item, int seed) {
        int result = 0;
        for (int i = 0; i < item.length(); i++) {
            result = result * seed + item.charAt(i);
        }
        return Math.abs(result % size);
    }

    public void add(String item) {
        for (int seed : seeds) {
            bitset.set(hash(item, seed));
        }
    }

    public boolean mightContain(String item) {
        for (int seed : seeds) {
            if (!bitset.get(hash(item, seed))) {
                return false;
            }
        }
        return true;
    }
}
