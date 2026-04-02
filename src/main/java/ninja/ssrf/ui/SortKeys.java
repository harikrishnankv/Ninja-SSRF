package ninja.ssrf.ui;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Monotonic keys for default "newest first" table sorting.
 */
public final class SortKeys {
    private static final AtomicLong SEQ = new AtomicLong();

    private SortKeys() {}

    public static long next() {
        return SEQ.incrementAndGet();
    }
}
