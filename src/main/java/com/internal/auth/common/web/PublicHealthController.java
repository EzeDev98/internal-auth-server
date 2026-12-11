package com.internal.auth.common.web;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Serves a detail-free health answer on the public port at /actuator/health.
 * Actuator moves to the management port when management.server.port is set, and Render only exposes the
 * main port, so without this the other apps could not tell whether this service and its database are awake.
 * It is registered only in that case, because otherwise Actuator already serves the same path.
 * Redis is not checked: rate limiting already falls back when Redis is down.
 */
@RestController
@ConditionalOnProperty("management.server.port")
public class PublicHealthController {

    private final JdbcTemplate jdbcTemplate;

    public PublicHealthController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/actuator/health")
    public ResponseEntity<Map<String, String>> health() {
        try {
            jdbcTemplate.queryForObject("SELECT 1", Integer.class);
            return ResponseEntity.ok(Map.of("status", "UP"));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(Map.of("status", "DOWN"));
        }
    }
}
