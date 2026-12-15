package com.loanfac.los.config;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.server.ResponseStatusException;

/**
 * Structured RFC 7807 ProblemDetail error handler with correlation IDs.
 * Never returns stack traces, raw SQL messages, or sensitive credential values.
 */
@RestControllerAdvice
@Order(Ordered.HIGHEST_PRECEDENCE)
public class GlobalExceptionHandler {

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ProblemDetail handleValidation(MethodArgumentNotValidException ex) {
        ProblemDetail pd = ProblemDetail.forStatusAndDetail(
            HttpStatus.BAD_REQUEST,
            "Request validation failed. Check the highlighted fields."
        );
        pd.setTitle("Validation Error");
        pd.setType(URI.create("urn:loanfac:error:validation"));
        pd.setProperty("correlationId", nextCorrelationId());
        Map<String, String> fieldErrors = new LinkedHashMap<>();
        for (FieldError fe : ex.getBindingResult().getFieldErrors()) {
            fieldErrors.put(fe.getField(), fe.getDefaultMessage());
        }
        pd.setProperty("fieldErrors", fieldErrors);
        pd.setProperty("error", pd.getDetail());
        return pd;
    }

    @ExceptionHandler(ResponseStatusException.class)
    public ProblemDetail handleStatusException(ResponseStatusException ex) {
        HttpStatus status = HttpStatus.valueOf(ex.getStatusCode().value());
        String detail = ex.getReason() != null ? ex.getReason() : status.getReasonPhrase();
        ProblemDetail pd = ProblemDetail.forStatusAndDetail(status, detail);
        pd.setTitle(status.getReasonPhrase());
        pd.setType(URI.create("urn:loanfac:error:" + status.value()));
        pd.setProperty("correlationId", nextCorrelationId());
        pd.setProperty("error", detail);
        return pd;
    }

    @ExceptionHandler(AccessDeniedException.class)
    public ProblemDetail handleAccessDenied(AccessDeniedException ex) {
        ProblemDetail pd = ProblemDetail.forStatusAndDetail(
            HttpStatus.FORBIDDEN,
            "Access denied: your role does not have permission for this operation."
        );
        pd.setTitle("Forbidden");
        pd.setType(URI.create("urn:loanfac:error:forbidden"));
        pd.setProperty("correlationId", nextCorrelationId());
        pd.setProperty("error", pd.getDetail());
        return pd;
    }

    @ExceptionHandler(IllegalStateException.class)
    public ProblemDetail handleIllegalState(IllegalStateException ex) {
        ProblemDetail pd = ProblemDetail.forStatusAndDetail(
            HttpStatus.SERVICE_UNAVAILABLE,
            ex.getMessage() != null ? ex.getMessage() : "Service security configuration error."
        );
        pd.setTitle("Configuration Error");
        pd.setType(URI.create("urn:loanfac:error:config"));
        pd.setProperty("correlationId", nextCorrelationId());
        pd.setProperty("error", pd.getDetail());
        return pd;
    }

    @ExceptionHandler(Exception.class)
    public ProblemDetail handleUnexpected(Exception ex) {
        ProblemDetail pd = ProblemDetail.forStatusAndDetail(
            HttpStatus.INTERNAL_SERVER_ERROR,
            "An unexpected server error occurred."
        );
        pd.setTitle("Internal Server Error");
        pd.setType(URI.create("urn:loanfac:error:internal"));
        pd.setProperty("correlationId", nextCorrelationId());
        pd.setProperty("error", pd.getDetail());
        return pd;
    }

    private static String nextCorrelationId() {
        return "ERR-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase();
    }
}
