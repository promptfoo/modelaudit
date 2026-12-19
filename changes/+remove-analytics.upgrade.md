ModelAudit no longer collects usage analytics or shares an analytics ID with Promptfoo. The `modelaudit.telemetry` module and PostHog dependency are gone. Telemetry toggles, project keys and custom PostHog proxy settings have no effect on ModelAudit. You can retire proxy routes dedicated to ModelAudit after upgrading all clients. Existing configuration files remain in place.

Direct Python callers can remove imports of `modelaudit.core_results.to_telemetry_severity`.
