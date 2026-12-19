package org.dexscope.app;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.ConnectivityManager;
import android.net.Uri;
import android.net.wifi.WifiManager;
import android.os.Vibrator;

/**
 * Calls of framework methods that state the permission they need. The
 * manifest declares VIBRATE, which buzz needs, and INTERNET, which no call
 * needs; ACCESS_NETWORK_STATE, which online needs, it does not declare.
 */
public final class Gated {
    private Gated() {}

    /** Needs VIBRATE. */
    public static void buzz(Vibrator vibrator) {
        vibrator.vibrate(20L);
    }

    /** Needs ACCESS_NETWORK_STATE. */
    public static boolean online(ConnectivityManager connectivity) {
        return connectivity.getActiveNetworkInfo() != null;
    }

    /** May need ACCESS_WIFI_STATE and ACCESS_FINE_LOCATION: conditional. */
    public static Object wifi(WifiManager wifi) {
        return wifi.getConnectionInfo();
    }

    /** Needs the permission its intent calls for. */
    public static void open(Activity activity, Intent intent) {
        activity.startActivityForResult(intent, 1);
    }

    /** Needs the read permission of the provider its URI names. */
    public static int rows(Context context, Uri uri) {
        Cursor cursor = context.getContentResolver().query(uri, null, null, null, null);
        return cursor == null ? 0 : cursor.getCount();
    }

    /** Reaches every call above. */
    public static void reach(Activity activity, Intent intent) {
        buzz((Vibrator) activity.getSystemService(Context.VIBRATOR_SERVICE));
        online((ConnectivityManager) activity.getSystemService(Context.CONNECTIVITY_SERVICE));
        wifi((WifiManager) activity.getSystemService(Context.WIFI_SERVICE));
        open(activity, intent);
        rows(activity, intent.getData());
    }
}
