/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.simchange;

import et.restlink.sas.sbbs.SubscriberSbb;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.DoubleSupplier;
import java.util.function.Supplier;

/**
 * SIM-change evidence for TEST deployments only: every lookup answers a date picked at
 * random — "changed recently" with probability {@code swappedRatio}, "changed long ago"
 * otherwise — for any number, known to the core or not.
 *
 * <p>This is fabricated evidence. It exists because a live core (MAP / S6a) has no
 * SIM-change source wired yet, so every subscriber would otherwise answer
 * {@code NO_EVIDENCE}. It is selected only by {@code sas.ecs.sim-change.source=test-random}
 * and the prod preflight refuses it (PRO-38). The label {@link #EVIDENCE_SOURCE} marks
 * every answer it gives in the audit trail.</p>
 *
 * <p>Each lookup is one independent draw; nothing is remembered per number, so the same
 * subscriber may be "swapped" on one request and "not swapped" on the next.</p>
 */
public final class RandomTestSimChangeSource implements SubscriberSbb.SimChangeSource {

    /** evidenceSource label of every answer from this source. */
    public static final String EVIDENCE_SOURCE = "TEST_RANDOM";

    private final double swappedRatio;
    private final Duration recent;
    private final Duration old;
    private final DoubleSupplier random;
    private final Supplier<Instant> now;

    /**
     * @param swappedRatio share of lookups answered "changed recently", in [0.0, 1.0]
     * @param recent       age of a "changed recently" answer (positive)
     * @param old          age of a "changed long ago" answer (positive)
     * @param random       one draw in [0.0, 1.0) per lookup
     * @param now          the clock the dates are computed from
     */
    public RandomTestSimChangeSource(double swappedRatio, Duration recent, Duration old,
                                     DoubleSupplier random, Supplier<Instant> now) {
        // Written so that NaN is refused as well.
        if (!(swappedRatio >= 0.0 && swappedRatio <= 1.0)) {
            throw new IllegalArgumentException("swappedRatio must be in [0.0, 1.0]: " + swappedRatio);
        }
        this.swappedRatio = swappedRatio;
        this.recent = positive(recent, "recent");
        this.old = positive(old, "old");
        this.random = Objects.requireNonNull(random, "random");
        this.now = Objects.requireNonNull(now, "now");
    }

    /** The random generator of the calling thread and the system clock. */
    public RandomTestSimChangeSource(double swappedRatio, Duration recent, Duration old) {
        // Not ThreadLocalRandom.current()::nextDouble: that binds the generator once, on the
        // bootstrap thread; a thread that never called current() itself is not seeded and
        // draws the same sequence after every boot.
        this(swappedRatio, recent, old, () -> ThreadLocalRandom.current().nextDouble(), Instant::now);
    }

    private static Duration positive(Duration age, String name) {
        Objects.requireNonNull(age, name);
        if (age.isZero() || age.isNegative()) {
            throw new IllegalArgumentException(name + " must be positive: " + age);
        }
        return age;
    }

    @Override
    public Optional<SubscriberSbb.SimChange> latest(String msisdnE164) {
        double r = random.getAsDouble();
        Instant at = now.get().minus(r < swappedRatio ? recent : old);
        return Optional.of(new SubscriberSbb.SimChange(at, EVIDENCE_SOURCE));
    }
}
