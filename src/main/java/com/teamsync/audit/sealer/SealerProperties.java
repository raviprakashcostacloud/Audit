package com.teamsync.audit.sealer;

import jakarta.validation.constraints.Positive;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

/**
 * Sealer settings. Kept apart from {@code AuditProperties} because the sealer runs as its own
 * process and needs almost none of the ingest configuration.
 */
@Validated
@ConfigurationProperties(prefix = "audit.sealer")
public record SealerProperties(

        /**
         * How far back to search for the last daily root before giving up.
         *
         * <p>Bounds the damage from a long outage: without a limit, a first run against an
         * unsealed bucket would walk backwards indefinitely. If nothing is found within the
         * window the sealer starts from the earliest day it can see and says so.
         */
        @DefaultValue("90") @Positive int maxLookbackDays,

        /**
         * After this much delay, a seal is flagged as late in the manifest.
         *
         * <p>A late seal is weaker evidence — an object could have been added to the window
         * before it was sealed — so an auditor is told outright instead of having to infer it
         * from timestamps.
         */
        @DefaultValue("2h") Duration lateAfter,

        /** Seal one specific day ({@code 2026-07-31}) instead of catching up. For testing. */
        @DefaultValue("") String window,

        /**
         * {@code seal} writes manifests; {@code verify} only checks existing ones and writes
         * nothing. Verify is the mode that downloads objects and re-hashes them, which is the
         * only way to confirm content still matches what was sealed.
         */
        @DefaultValue("seal") String mode,

        /**
         * Re-download every object and recompute its hash during verification.
         *
         * <p>Off by default: metadata comparison catches a missing or replaced object cheaply,
         * while a deep pass transfers the whole archive. Turn it on for an audit, not for a
         * routine check.
         */
        @DefaultValue("false") boolean deepVerify
) {

    public boolean isVerifyMode() {
        return "verify".equalsIgnoreCase(mode);
    }
}
