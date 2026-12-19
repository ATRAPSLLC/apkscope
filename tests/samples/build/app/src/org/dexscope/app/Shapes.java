package org.dexscope.app;

import java.util.AbstractList;
import java.util.ArrayList;
import java.util.LinkedList;
import java.util.List;

/** A class hierarchy, and values of its types meeting. */
public final class Shapes {
    private Shapes() {}

    /** An interface every shape implements. */
    public interface Shape {
        double area();
    }

    /** The base of the shapes, abstract. */
    public abstract static class Base implements Shape {
        public abstract String name();

        public String describe() {
            return name() + area();
        }
    }

    /** A square, overridden by Cube. */
    public static class Square extends Base {
        protected final double side;

        public Square(double side) {
            this.side = side;
        }

        @Override
        public double area() {
            return side * side;
        }

        @Override
        public String name() {
            return "square";
        }
    }

    /** A cube, the only override of Square. */
    public static class Cube extends Square {
        public Cube(double side) {
            super(side);
        }

        @Override
        public double area() {
            return 6 * super.area();
        }

        @Override
        public String name() {
            return "cube";
        }
    }

    /** A circle, final: a call on it has one body. */
    public static final class Circle extends Base {
        private final double radius;

        public Circle(double radius) {
            this.radius = radius;
        }

        @Override
        public double area() {
            return Math.PI * radius * radius;
        }

        @Override
        public String name() {
            return "circle";
        }
    }

    /** An ArrayList and a LinkedList meet: their join is AbstractList. */
    public static AbstractList<String> either(boolean array) {
        AbstractList<String> list;
        if (array) {
            list = new ArrayList<>();
        } else {
            list = new LinkedList<>();
        }
        list.add("x");
        return list;
    }

    /** null meets a list: the join is the list's type. */
    public static List<String> maybe(boolean none) {
        List<String> list = none ? null : new ArrayList<>();
        return list;
    }

    /** A virtual call on a receiver of exact type: Square's own body. */
    public static double exact(double side) {
        Square square = new Square(side);
        return square.area();
    }

    /** A virtual call on a final class: Circle's body. */
    public static String sealed(Circle circle) {
        return circle.name();
    }

    /** A virtual call on the base: Square's, Cube's, Circle's or Far's body. */
    public static double virtual(Base base) {
        return base.area();
    }

    /** An interface call: every shape's body. */
    public static double through(Shape shape) {
        return shape.area();
    }

    /** A class the other DEX file defines, as the receiver and as a value. */
    public static double far(double side) {
        Base base = new Far(side);
        return base.area() + virtual(base);
    }
}
