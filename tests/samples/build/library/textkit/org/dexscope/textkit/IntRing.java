package org.dexscope.textkit;

/** A fixed-capacity ring of ints that drops its oldest value when full. */
public final class IntRing {
    private final int[] values;
    private int head;
    private int size;

    /** An empty ring holding at most {@code capacity} values. */
    public IntRing(int capacity) {
        if (capacity <= 0) {
            throw new IllegalArgumentException("capacity");
        }
        values = new int[capacity];
    }

    /** Adds {@code value}, dropping the oldest value when the ring is full. */
    public void push(int value) {
        int tail = (head + size) % values.length;
        values[tail] = value;
        if (size == values.length) {
            head = (head + 1) % values.length;
        } else {
            size++;
        }
    }

    /** Removes and returns the oldest value. */
    public int pop() {
        if (size == 0) {
            throw new IllegalStateException("empty");
        }
        int value = values[head];
        head = (head + 1) % values.length;
        size--;
        return value;
    }

    /** How many values the ring holds. */
    public int size() {
        return size;
    }

    /** The sum of the values the ring holds. */
    public long sum() {
        long total = 0;
        for (int i = 0; i < size; i++) {
            total += values[(head + i) % values.length];
        }
        return total;
    }
}
