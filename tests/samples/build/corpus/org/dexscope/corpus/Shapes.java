package org.dexscope.corpus;

import java.io.IOException;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.util.Comparator;
import java.util.List;
import java.util.function.Function;
import java.util.function.Supplier;

/** Interfaces, enums, nested classes, generics, lambdas and annotations of every value type. */
public class Shapes<T extends Comparable<T>> implements Comparator<T> {

    /** An annotation type with an element of every kind and defaults. */
    @Retention(RetentionPolicy.RUNTIME)
    @Target({ElementType.TYPE, ElementType.FIELD, ElementType.METHOD, ElementType.PARAMETER,
            ElementType.CONSTRUCTOR})
    public @interface Everything {
        byte b() default 1;
        short s() default -2;
        char c() default 'c';
        int i() default 1 << 20;
        long j() default Long.MIN_VALUE;
        float f() default 0.25f;
        double d() default 1e300;
        boolean z() default true;
        String text() default "default";
        Class<?> type() default Object.class;
        Color color() default Color.GREEN;
        int[] numbers() default {1, 2, 3};
        String[] words() default {};
        Marker marker() default @Marker("inner");
    }

    /** A nested annotation. */
    @Retention(RetentionPolicy.CLASS)
    public @interface Marker {
        String value();
    }

    /** An enum with state and behaviour. */
    public enum Color {
        RED(0xff0000), GREEN(0x00ff00), BLUE(0x0000ff) {
            @Override
            public String label() {
                return "deep " + super.label();
            }
        };

        private final int rgb;

        Color(int rgb) {
            this.rgb = rgb;
        }

        public int rgb() {
            return rgb;
        }

        public String label() {
            return name().toLowerCase();
        }
    }

    /** An interface with default and static methods. */
    public interface Named {
        String name();

        default String greet() {
            return "hello " + name();
        }

        static Named of(String n) {
            return () -> n;
        }
    }

    /** An abstract base. */
    public abstract static class Base implements Named {
        protected abstract int weight();

        public final int doubled() {
            return weight() * 2;
        }
    }

    /** A static nested class. */
    public static class Leaf extends Base {
        @Everything(b = 9, s = 300, c = 'z', i = -1, j = 1L << 50, f = -1.0f, d = 0.0, z = false,
                text = "leaf", type = int[][].class, color = Color.BLUE, numbers = {7},
                words = {"a", "b"}, marker = @Marker("m"))
        public int value = 3;

        @Override
        public String name() {
            return "leaf";
        }

        @Override
        protected int weight() {
            return value;
        }
    }

    /** An inner (non-static) class. */
    public class Inner {
        final T held;

        Inner(T held) {
            this.held = held;
        }

        int against(T other) {
            return compare(held, other);
        }
    }

    private final List<T> items;

    @Everything
    public Shapes(List<T> items) {
        this.items = items;
    }

    @Override
    public int compare(T a, T b) {
        return a.compareTo(b);
    }

    @Deprecated
    public T max() throws IOException, IllegalStateException {
        if (items.isEmpty()) {
            throw new IOException("empty");
        }
        T best = items.get(0);
        for (T t : items) {
            if (compare(t, best) > 0) {
                best = t;
            }
        }
        return best;
    }

    public <R> R apply(@Everything(text = "param") Function<? super T, ? extends R> f, final int index) {
        return f.apply(items.get(index));
    }

    public Supplier<String> lambdas(int base) {
        Function<Integer, Integer> square = x -> x * x + base;
        Function<Object, String> show = String::valueOf;
        Runnable r = new Runnable() {
            @Override
            public void run() {
                System.out.println(base);
            }
        };
        class Local {
            int twice() {
                return base * 2;
            }
        }
        r.run();
        return () -> show.apply(square.apply(new Local().twice()));
    }

    public static String colors(Color c) {
        switch (c) {
            case RED: return "r";
            case GREEN: return "g";
            default: return c.label();
        }
    }
}
