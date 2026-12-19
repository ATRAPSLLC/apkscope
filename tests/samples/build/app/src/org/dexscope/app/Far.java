package org.dexscope.app;

/** A square defined in the second DEX file, extending one of the first. */
public class Far extends Shapes.Square {
    public Far(double side) {
        super(side);
    }

    @Override
    public double area() {
        return super.area() / 2;
    }
}
