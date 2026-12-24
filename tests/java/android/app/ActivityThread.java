package android.app;

import java.util.HashMap;
import java.util.Map;

/** Stand-in for the parts of Android's ActivityThread that the agent reads. */
public class ActivityThread {
    static class ActivityClientRecord {
        Object activity;
        boolean paused;

        ActivityClientRecord(Object activity, boolean paused) {
            this.activity = activity;
            this.paused = paused;
        }
    }

    static final ActivityThread current = new ActivityThread();
    final Map<Object, ActivityClientRecord> mActivities = new HashMap<>();

    public static ActivityThread currentActivityThread() {
        return current;
    }

    public static void add(Object activity, boolean paused) {
        current.mActivities.put(new Object(), new ActivityClientRecord(activity, paused));
    }
}
