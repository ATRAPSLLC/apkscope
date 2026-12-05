package org.dexscope.manifest;

/** A service that binds to nothing. */
public class Sync extends android.app.Service {
    @Override
    public android.os.IBinder onBind(android.content.Intent intent) {
        return null;
    }
}
