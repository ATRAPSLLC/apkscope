package org.dexscope.hello;

/** A benign activity-shaped class: it greets, counts, and holds a page script. */
public class Main {
    /**
     * The script a WebView of the app would run. Its text reads as
     * JavaScript (`function(`, `var `, `document.`, `window.`), which is what
     * a format detector must not mistake the DEX for.
     */
    public static final String PAGE_SCRIPT =
        "function ready() { var title = document.title; window.status = title; }";

    /** Returns the greeting the fixture states. */
    public static String greeting(String name) {
        return "hello, " + name;
    }

    /** Returns the sum of the first n integers. */
    public static int sum(int n) {
        int total = 0;
        for (int i = 1; i <= n; i++) {
            total += i;
        }
        return total;
    }

    /** Returns the page script, so the constant is code's and not only a field's. */
    public static String script() {
        return PAGE_SCRIPT;
    }
}
