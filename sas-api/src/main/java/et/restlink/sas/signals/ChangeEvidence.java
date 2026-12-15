/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.signals;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * What the network says about a change of the identity behind a number (here: the device).
 *
 * <ul>
 *   <li>{@link State#CHANGED} — the identity changed; the current one was first seen at
 *       {@link #at()}.</li>
 *   <li>{@link State#MONITORED} — no change since {@link #at()}, when the network started
 *       watching. Nothing is known about before it.</li>
 *   <li>{@link State#NO_EVIDENCE} — nothing can be said. Fail closed.</li>
 * </ul>
 */
public record ChangeEvidence(State state, Instant at) {

    public enum State { NO_EVIDENCE, CHANGED, MONITORED }

    public ChangeEvidence {
        Objects.requireNonNull(state, "state");
        if ((state == State.NO_EVIDENCE) != (at == null)) {
            throw new IllegalArgumentException("CHANGED and MONITORED carry a time, NO_EVIDENCE none");
        }
    }

    public static ChangeEvidence noEvidence() {
        return new ChangeEvidence(State.NO_EVIDENCE, null);
    }

    public static ChangeEvidence changedAt(Instant at) {
        return new ChangeEvidence(State.CHANGED, Objects.requireNonNull(at, "at"));
    }

    public static ChangeEvidence noChangeSince(Instant since) {
        return new ChangeEvidence(State.MONITORED, Objects.requireNonNull(since, "since"));
    }

    /**
     * Was there a change within the last {@code window}? {@code null} when that cannot be
     * said: no evidence, or a history shorter than the window.
     */
    public Boolean changedWithin(Duration window, Instant now) {
        Instant from = now.minus(window);
        return switch (state) {
            case CHANGED -> !at.isBefore(from);
            case MONITORED -> at.isAfter(from) ? null : Boolean.FALSE;
            case NO_EVIDENCE -> null;
        };
    }
}
