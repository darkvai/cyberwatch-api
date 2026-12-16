const { normalizePayload, mapSeverity } = require('../../src/services/logsIngestionService');

describe('Log Normalization Business Logic', () => {
    test('maps Winlogbeat 4625 to Auth_Failure', () => {
        const res = normalizePayload({
            body: {
                host: { hostname: 'DC-01', ip: ['10.0.0.5'] },
                event: { code: '4625', severity: 'high' },
                message: 'Failed logon',
            },
        });
        expect(res.event_type).toBe('Auth_Failure');
        expect(res.severity).toBe('High');
    });

    test('extracts command_line for Winlogbeat 4688 (T1059.001 / T1490)', () => {
        const res = normalizePayload({
            body: {
                host: { hostname: 'HR-PC' },
                event: { code: '4688' },
                process: { command_line: 'powershell -enc SQBFAFgA' },
            },
        });
        expect(res.event_type).toBe('Process_Creation');
        expect(res.command_line).toContain('-enc');
    });

    test('maps CEF deny logs to Firewall_Deny', () => {
        const res = normalizePayload({
            body: { raw: 'CEF:0|Fortinet|FortiGate|7.0|Deny|Port scan|7|src=10.0.0.9 shost=FW-01' },
        });
        expect(res.event_type).toBe('Firewall_Deny');
        expect(res.severity).toBe('High');
    });

    // ── Additional coverage ─────────────────────────────────────────────

    test('maps severity "critical" and numeric "10" to Critical', () => {
        expect(mapSeverity('critical')).toBe('Critical');
        expect(mapSeverity('10')).toBe('Critical');
        expect(mapSeverity('fatal')).toBe('Critical');
    });

    test('maps severity "medium", "warning" and numeric "5" to Medium', () => {
        expect(mapSeverity('medium')).toBe('Medium');
        expect(mapSeverity('warning')).toBe('Medium');
        expect(mapSeverity('5')).toBe('Medium');
    });

    test('maps unknown severity to Low', () => {
        expect(mapSeverity('info')).toBe('Low');
        expect(mapSeverity(undefined)).toBe('Low');
    });

    test('falls back to CyberWatch JSON format when no host or CEF', () => {
        const res = normalizePayload({
            body: {
                hostname: 'AGENT-01',
                ip_address: '192.168.1.10',
                event_type: 'USB_Insert',
                message: 'USB device inserted',
                severity: 'Low',
            },
        });
        expect(res.hostname).toBe('AGENT-01');
        expect(res.event_type).toBe('USB_Insert');
        expect(res.severity).toBe('Low');
    });

    test('keeps command_line from native JSON logs', () => {
        const res = normalizePayload({
            body: {
                hostname: 'AGENT-01',
                ip_address: '192.168.1.10',
                event_type: 'Process_Creation',
                message: 'Process started',
                severity: 'High',
                command_line: 'powershell -enc SQBFAFgA',
            },
        });
        expect(res.command_line).toBe('powershell -enc SQBFAFgA');
    });

    test('accepts missing command_line from native JSON logs', () => {
        const res = normalizePayload({
            body: {
                hostname: 'SOURCE-02',
                ip_address: '192.168.0.9',
                event_type: 'Failed Authentification',
                severity: 'Medium',
            },
        });
        expect(res.command_line).toBeNull();
    });

    test('extracts hostname and ip from CEF extension fields', () => {
        const res = normalizePayload({
            body: { raw: 'CEF:0|Palo Alto|PAN-OS|10|Allow|Traffic|3|src=172.16.0.5 shost=WEB-SRV' },
        });
        expect(res.hostname).toBe('WEB-SRV');
        expect(res.ip_address).toBe('172.16.0.5');
    });

    test('handles Winlogbeat 1102 (Audit_Log_Cleared)', () => {
        const res = normalizePayload({
            body: {
                host: { hostname: 'SRV-DC' },
                event: { code: '1102' },
                message: 'Audit log was cleared',
            },
        });
        expect(res.event_type).toBe('Audit_Log_Cleared');
    });

    // ── Winlogbeat hostname resolution (regression: k6 found every host collapsing into one asset) ──

    describe('Winlogbeat hostname resolution', () => {
        const winlogbeat = (host, winlog = {}) =>
            normalizePayload({
                body: { host, winlog: { event_id: 4625, ...winlog }, message: 'Failed logon' },
            });

        test('reads the ECS field host.name (what Beats/Logstash actually send)', () => {
            const res = winlogbeat({ name: 'WKS-01', ip: ['10.0.1.1'] });
            expect(res.hostname).toBe('WKS-01');
            expect(res.ip_address).toBe('10.0.1.1');
        });

        test('different hosts stay different assets (no collapse into unknown-win-host)', () => {
            const a = winlogbeat({ name: 'WKS-01' });
            const b = winlogbeat({ name: 'WKS-02' });
            expect(a.hostname).not.toBe(b.hostname);
            expect([a.hostname, b.hostname]).not.toContain('unknown-win-host');
        });

        test('prefers host.name over host.hostname and winlog.computer_name', () => {
            const res = winlogbeat(
                { name: 'ECS-NAME', hostname: 'LEGACY-NAME' },
                { computer_name: 'WINLOG-NAME' }
            );
            expect(res.hostname).toBe('ECS-NAME');
        });

        test('falls back to host.hostname, then winlog.computer_name', () => {
            expect(winlogbeat({ hostname: 'LEGACY-NAME' }).hostname).toBe('LEGACY-NAME');
            expect(winlogbeat(undefined, { computer_name: 'WINLOG-NAME' }).hostname).toBe('WINLOG-NAME');
        });

        test('uses unknown-win-host only when no host field is present at all', () => {
            const res = winlogbeat(undefined);
            expect(res.hostname).toBe('unknown-win-host');
            expect(res.ip_address).toBe('0.0.0.0');
        });
    });
});
