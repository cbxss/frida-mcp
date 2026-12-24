package android.util;

import java.io.PrintWriter;
import java.io.StringWriter;

/** Stand-in for Android's Log. */
public class Log {
    public static String getStackTraceString(Throwable t) {
        StringWriter out = new StringWriter();
        t.printStackTrace(new PrintWriter(out));
        return out.toString();
    }
}
