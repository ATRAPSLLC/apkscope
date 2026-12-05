package org.dexscope.manifest;

/** The launcher activity, with one native method its library exports. */
public class Main extends android.app.Activity {
    native int ping();
}
