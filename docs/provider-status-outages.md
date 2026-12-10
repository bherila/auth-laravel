# Identity-status outages

The status check is read-only even though its endpoint uses POST. It retries a transient failure once, within the original five-second status-request deadline. Connection time is bounded by the remaining budget and at most three seconds. The wait for the response headers is bounded by the budget remaining when the attempt starts, and each read of the streamed body waits only for what remains of the deadline, so a provider that sends its headers late and then stalls or trickles the body is refused at the deadline, not one idle timeout later. Both attempts and the 50–100 millisecond jitter share that deadline; a retry never receives another five-second deadline.

Only this status read retries. The shared reconciliation transport does not retry tombstone acknowledgements or other writes. Temporary connection errors, timeouts, empty/incomplete bodies and HTTP 500/502/503/504 may retry. Credential errors, throttling, TLS failures, invalid JSON, oversized bodies and invalid status claims do not. A valid Retry-After delay is honored only when another attempt still fits within the original budget; otherwise the application returns the existing retryable 503.

Verification remains required before protected work. A failed check never becomes an active identity, never extends a successful observation's freshness, and never adopts a new credential generation. A retry reporting an inactive identity or a changed generation ends the local sign-in. An unavailable provider keeps the local session and refuses the request with 503 and Retry-After: 30. Logout remains reachable. Existing enforcement, freshness and application authorization policy are unchanged.

## Safe structured diagnostics

A transient first failure emits `Provider identity status check retrying.` at notice level with `reason`, `http_status`, `attempt`, `delay_ms` and `elapsed_ms`. This counts recoverable failures even when the second attempt succeeds.

The browser middleware's final refusal emits `Provider session verification unavailable.` at warning level with `reason`, `http_status`, `attempts`, `elapsed_ms` and an allowlisted HTTP `method`. Count this separately from retries to avoid treating two failed attempts as two user-visible errors.

Reasons distinguish `timeout`, `empty_body`, `incomplete_body`, `connection_error`, `http_error`, `tls_error`, `invalid_json`, `oversized_body`, `read_error`, `invalid_response`, configuration failures and `cache_lock_timeout`. `verification_unavailable` covers existing session/cache failures that supply no finer safe diagnostic. A null HTTP status means no response headers were available; a timeout or empty-body error with HTTP 200 means headers arrived but verification still did not obtain a usable body.

The package records no subject, profile, token, client credential, URL, request or response body, raw exception message or exception chain in these events. Public error messages and response bodies remain generic. Transport classification reads only safe numeric handler data, exception types and stream timeout metadata; it does not log transport text.

Use the application's existing logging pipeline to count reasons by release and time window. Correlate with provider response timings, PHP-FPM max-children warnings, worker memory and traffic. An origin HTTP 200 alone does not prove the application consumed a complete response, and increasing pool capacity alone does not establish that saturation caused an earlier incident.
