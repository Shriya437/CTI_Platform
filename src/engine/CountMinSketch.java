package engine;

public class CountMinSketch {
    private final int width;
    private final int depth;
    private final int[][] table;

    public CountMinSketch(int w, int d) {
        this.width = w;
        this.depth = d;
        this.table = new int[d][w];
    }

    private int hash(String item, int i) {
        int hash = item.hashCode();
        return Math.abs((hash ^ i) % width);
    }

    public void add(String item) {
        for (int i = 0; i < depth; i++) {
            table[i][hash(item, i)]++;
        }
    }

    public int estimate(String item) {
        int min = Integer.MAX_VALUE;
        for (int i = 0; i < depth; i++) {
            min = Math.min(min, table[i][hash(item, i)]);
        }
        return min;
    }
}
