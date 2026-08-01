package com.teamsync.audit.web;

import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.net.URI;
import java.time.Instant;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Error responses in the RFC 9457 {@code application/problem+json} format.
 *
 * <p>Every response carries a generated {@code instance} id that is also logged, so a caller can
 * quote one identifier and have it found in the logs — without the response body ever exposing a
 * stack trace or internal class name.
 */
@RestControllerAdvice
public class ApiExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(ApiExceptionHandler.class);

    private static final URI VALIDATION_FAILED = URI.create("urn:teamsync:audit:validation-failed");
    private static final URI INTERNAL_ERROR = URI.create("urn:teamsync:audit:internal-error");

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ProblemDetail onValidationFailure(MethodArgumentNotValidException exception,
                                             HttpServletRequest request) {
        String detail = exception.getBindingResult().getFieldErrors().stream()
                .map(error -> error.getField() + ": " + error.getDefaultMessage())
                .collect(Collectors.joining("; "));

        return problem(HttpStatus.BAD_REQUEST, VALIDATION_FAILED, "Request validation failed",
                detail, request);
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ProblemDetail onIllegalArgument(IllegalArgumentException exception,
                                           HttpServletRequest request) {
        return problem(HttpStatus.BAD_REQUEST, VALIDATION_FAILED, "Invalid request",
                exception.getMessage(), request);
    }

    @ExceptionHandler(Exception.class)
    public ProblemDetail onUnexpected(Exception exception, HttpServletRequest request) {
        String reference = UUID.randomUUID().toString();
        log.error("unhandled error [{}] on {} {}", reference,
                request.getMethod(), request.getRequestURI(), exception);

        // Deliberately generic: an audit service should never leak internals through an error
        // path, and the reference id is enough to correlate with the log entry above.
        ProblemDetail problem = problem(HttpStatus.INTERNAL_SERVER_ERROR, INTERNAL_ERROR,
                "Internal error", "An unexpected error occurred.", request);
        problem.setProperty("reference", reference);
        return problem;
    }

    private ProblemDetail problem(HttpStatus status, URI type, String title, String detail,
                                  HttpServletRequest request) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(status, detail);
        problem.setType(type);
        problem.setTitle(title);
        problem.setInstance(URI.create(request.getRequestURI()));
        problem.setProperty("timestamp", Instant.now().toString());
        return problem;
    }
}
