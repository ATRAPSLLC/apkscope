package org.dexscope.app;

import android.app.Activity;
import android.os.Bundle;

/** The application's activity: it reaches every method of the fixture. */
public class Main extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        String name = getPackageName();
        int code = Calls.exits(name.length()) + Calls.halts(name.length());
        code += Calls.guarded(name.length());
        code += Calls.keyed(Calls.required(name)) + Calls.measured(name, Calls.built(name, code));
        double area = Shapes.exact(code) + Shapes.far(code) + Shapes.through(new Shapes.Cube(code));
        area += Shapes.virtual(new Shapes.Circle(code)) + Shapes.either(code > 0).size();
        setTitle(Shapes.sealed(new Shapes.Circle(area)) + Shapes.maybe(area > 0));
        Gated.reach(this, getIntent());
    }
}
