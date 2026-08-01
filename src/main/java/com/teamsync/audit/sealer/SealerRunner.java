package com.teamsync.audit.sealer;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.ExitCodeGenerator;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.LocalDate;
import java.time.ZoneOffset;

/**
 * Entry point for the {@code sealer} profile: does the work, reports, exits.
 *
 * <p>Runs as a scheduled job rather than a thread inside the ingest service, for three reasons.
 * The ingest deployment has several replicas and all of them would fire the same schedule, so it
 * would need leader election. Sealing is bursty — thousands of listings and metadata reads — and
 * would compete with the ingest hot path. And a fault in the sealer would take an ingest pod with
 * it, stopping audit collection to protect audit evidence, which is precisely backwards.
 *
 * <p>The exit code is the contract with the scheduler. A sealer that fails silently is worse than
 * one that does not run: the hole in the evidence looks the same either way, but only a non-zero
 * exit gets noticed.
 */
@Component
@Profile("sealer")
public class SealerRunner implements ApplicationRunner, ExitCodeGenerator {

    private static final Logger log = LoggerFactory.getLogger(SealerRunner.class);

    private static final int OK = 0;
    private static final int FAILED = 1;
    /** Sealed, but something needs a human: gaps found, or a late seal. */
    private static final int WARNINGS = 2;

    private final SealerService sealer;
    private final VerificationService verifier;
    private final SealerProperties config;
    private final ApplicationContext context;
    private final Clock clock;

    private int exitCode = OK;

    public SealerRunner(SealerService sealer,
                        VerificationService verifier,
                        SealerProperties config,
                        ApplicationContext context,
                        Clock clock) {
        this.sealer = sealer;
        this.verifier = verifier;
        this.config = config;
        this.context = context;
        this.clock = clock;
    }

    @Override
    public void run(ApplicationArguments args) {
        try {
            if (config.isVerifyMode()) {
                verify();
            } else {
                seal();
            }
        } catch (SealerException e) {
            log.error("sealer failed: {}", e.getMessage(), e);
            exitCode = FAILED;
        } catch (RuntimeException e) {
            log.error("sealer failed unexpectedly", e);
            exitCode = FAILED;
        }

        // Exit explicitly. Nothing here is a long-running server, and leaving the context up would
        // make a CronJob pod hang until its deadline instead of reporting a result.
        System.exit(org.springframework.boot.SpringApplication.exit(context, this));
    }

    private void seal() {
        SealerService.SealResult result = config.window().isBlank()
                ? sealer.catchUp()
                : sealer.sealWindow(parseWindow());

        log.info("sealed {} hour(s) and {} day(s): {} objects, {} records ({} hours already sealed)",
                result.hoursSealed, result.daysSealed, result.objectsSealed, result.recordsSealed,
                result.hoursSkipped);

        result.dailyRoots.forEach((date, root) ->
                // The line to publish outside your own infrastructure. A root that left the
                // building six months ago is the part you cannot quietly revise later.
                log.info("PUBLISH THIS — daily root {} = {}", date, root));

        if (!result.gaps.isEmpty()) {
            log.warn("offset gaps found in {} partition-hour(s):", result.gaps.size());
            result.gaps.forEach(gap -> log.warn("  {}", gap));
            log.warn("dead-lettered records also produce gaps; cross-check the DLQ before "
                    + "concluding anything is lost");
            exitCode = WARNINGS;
        }

        if (result.lateSeals > 0) {
            log.warn("{} window(s) sealed late — objects could have been added before sealing",
                    result.lateSeals);
            exitCode = WARNINGS;
        }
    }

    private void verify() {
        LocalDate date = config.window().isBlank()
                ? LocalDate.now(clock.withZone(ZoneOffset.UTC)).minusDays(1)
                : parseWindow();

        log.info("verifying {} (deep={})", date, config.deepVerify());

        VerificationService.Report report = verifier.verifyDay(date);
        report.logTo(log);

        if (!report.intact()) {
            exitCode = FAILED;
        } else if (report.sealedLate || !report.notes.isEmpty()) {
            exitCode = WARNINGS;
        }
    }

    private LocalDate parseWindow() {
        try {
            return LocalDate.parse(config.window());
        } catch (RuntimeException e) {
            throw new SealerException(
                    "audit.sealer.window must be an ISO date such as 2026-07-31, was: "
                            + config.window(), e);
        }
    }

    @Override
    public int getExitCode() {
        return exitCode;
    }
}
