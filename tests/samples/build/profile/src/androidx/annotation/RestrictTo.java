// A stub of androidx.annotation.RestrictTo.
package androidx.annotation;

public @interface RestrictTo {
    Scope[] value();

    enum Scope { LIBRARY, LIBRARY_GROUP }
}
