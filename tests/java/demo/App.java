package demo;

import android.app.ActivityThread;

/** Target process for test_java.py. */
public class App {
    static class PausedActivity {}

    static class MainActivity {}

    static final App keep = new App();

    static int add(int a, int b) {
        return a + b;
    }

    static byte[] flip(byte[] in) {
        byte[] out = in.clone();
        for (int i = 0; i < out.length; i++) out[i] ^= (byte) 0x80;
        return out;
    }

    static void fail() {
        throw new IllegalStateException("boom");
    }

    public static void main(String[] args) throws Exception {
        ActivityThread.add(new PausedActivity(), true);
        ActivityThread.add(new MainActivity(), false);
        System.out.println("ready");
        while (true) {
            add(2, 3);
            flip(new byte[] {1, (byte) 0xff});
            try {
                fail();
            } catch (IllegalStateException expected) {
            }
            Thread.sleep(50);
        }
    }
}
