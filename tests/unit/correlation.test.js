const correlationEngine = require('../../src/services/correlationEngine');
const incidentService = require('../../src/services/incidentService');

jest.mock('../../src/services/incidentService');

describe('Correlation Engine Sliding Window', () => {
    beforeEach(async () => {
        await correlationEngine.resetState();
    });

    beforeEach(() => {
        jest.clearAllMocks();
        jest.useFakeTimers();
    });

    afterEach(() => {
        jest.useRealTimers();
    });

    test('triggers T1110 on 5th Auth_Failure within 2 minutes', async () => {
        const assetId = 'asset-1';
        const log = { _id: 'log-1', event_type: 'Auth_Failure' };

        for (let i = 0; i < 4; i++) {
            await correlationEngine.evaluate({ ...log, _id: `log-t1110-${i}` }, assetId);
        }
        expect(incidentService.createOrDedupeSystemIncident).not.toHaveBeenCalled();

        await correlationEngine.evaluate(log, assetId);
        expect(incidentService.createOrDedupeSystemIncident).toHaveBeenCalledTimes(1);
    });

    test('does NOT trigger T1110 if events expire outside the 2-minute window', async () => {
        const assetId = 'asset-2';
        const log = { _id: 'log-2', event_type: 'Auth_Failure' };

        for (let i = 0; i < 4; i++) {
            await correlationEngine.evaluate({ ...log, _id: `log-t1110-${i}` }, assetId);
        }

        // Fast-forward 3 minutes so the first 4 events drop out of the window
        jest.advanceTimersByTime(3 * 60 * 1000);

        await correlationEngine.evaluate(log, assetId);
        expect(incidentService.createOrDedupeSystemIncident).not.toHaveBeenCalled();
    });

    test('triggers T1490 immediately on shadow copy deletion', async () => {
        const log = {
            _id: 'log-3',

            event_type: 'Process_Creation',
            command_line: 'vssadmin delete shadows /all /quiet',
        };

        await correlationEngine.evaluate(log, 'asset-3');
        expect(incidentService.createOrDedupeSystemIncident).toHaveBeenCalledWith(
            expect.objectContaining({
                rule: expect.objectContaining({ id: 'RULE_T1490_SHADOW_DELETE', assignedTier: 'L3' }),
            })
        );
    });

    // ── Additional coverage ─────────────────────────────────────────────

    test('triggers T1059.001 on obfuscated PowerShell (single-event rule)', async () => {
        const log = {
            _id: 'log-ps',

            event_type: 'Process_Creation',
            command_line: 'powershell.exe -encodedcommand ZABpAHIA',
        };

        await correlationEngine.evaluate(log, 'asset-ps');
        expect(incidentService.createOrDedupeSystemIncident).toHaveBeenCalledWith(
            expect.objectContaining({
                rule: expect.objectContaining({ id: 'RULE_T1059_001_POWERSHELL' }),
            })
        );
    });

    test('does NOT trigger T1059.001 for benign process creation', async () => {
        const log = {
            _id: 'log-benign',

            event_type: 'Process_Creation',
            command_line: 'notepad.exe readme.txt',
        };

        await correlationEngine.evaluate(log, 'asset-benign');
        // T1490 and T1059.001 both have threshold 1 but require regex match
        expect(incidentService.createOrDedupeSystemIncident).not.toHaveBeenCalled();
    });

    test('resets the window after a threshold trigger', async () => {
        const assetId = 'asset-reset';
        const log = { _id: 'log-r', event_type: 'Auth_Failure' };

        // Trigger once (5 events)
        for (let i = 0; i < 5; i++) {
            await correlationEngine.evaluate({ ...log, _id: `log-t1110-${i}` }, assetId);
        }
        expect(incidentService.createOrDedupeSystemIncident).toHaveBeenCalledTimes(1);

        // After trigger the window is cleared – 4 more should NOT trigger
        jest.clearAllMocks();
        for (let i = 0; i < 4; i++) {
            await correlationEngine.evaluate({ ...log, _id: `log-t1110-after-${i}` }, assetId);
        }
        expect(incidentService.createOrDedupeSystemIncident).not.toHaveBeenCalled();
    });

    // ── F15: the asset hostname must reach incident creation ────────────
    // Real LogEvent documents have no hostname field, so it has to be passed explicitly.

    test('passes the hostname through on the single-event path (T1490)', async () => {
        const log = {
            _id: 'log-host-1',
            event_type: 'Process_Creation',
            command_line: 'vssadmin delete shadows /all /quiet',
        };

        await correlationEngine.evaluate(log, 'asset-host-1', 'srv-01');

        expect(incidentService.createOrDedupeSystemIncident).toHaveBeenCalledWith(
            expect.objectContaining({ hostname: 'srv-01', assetId: 'asset-host-1' })
        );
    });

    test('passes the hostname through on the threshold path (T1110)', async () => {
        const assetId = 'asset-host-2';
        const log = { event_type: 'Auth_Failure' };

        for (let i = 0; i < 5; i++) {
            await correlationEngine.evaluate({ ...log, _id: `log-host-t1110-${i}` }, assetId, 'pc-7');
        }

        expect(incidentService.createOrDedupeSystemIncident).toHaveBeenCalledTimes(1);
        expect(incidentService.createOrDedupeSystemIncident).toHaveBeenCalledWith(
            expect.objectContaining({ hostname: 'pc-7', assetId })
        );
    });
    test('triggers T1070.001 immediately when the audit log is cleared', async () => {
        const log = { _id: 'log-1102', event_type: 'Audit_Log_Cleared' };

        await correlationEngine.evaluate(log, 'asset-logclear');

        expect(incidentService.createOrDedupeSystemIncident).toHaveBeenCalledWith(
            expect.objectContaining({
                rule: expect.objectContaining({
                    id: 'RULE_T1070_001_LOG_CLEAR',
                    severity: 'Critical',
                    assignedTier: 'L3',
                }),
            })
        );
    });
    test('triggers T1046 on the 10th Firewall_Deny within 1 minute', async () => {
        const assetId = 'asset-scan-1';
        const log = { event_type: 'Firewall_Deny' };

        for (let i = 0; i < 9; i++) {
            await correlationEngine.evaluate({ ...log, _id: `log-scan-${i}` }, assetId);
        }
        expect(incidentService.createOrDedupeSystemIncident).not.toHaveBeenCalled();

        await correlationEngine.evaluate({ ...log, _id: `log-scan-9` }, assetId);
        expect(incidentService.createOrDedupeSystemIncident).toHaveBeenCalledTimes(1);
    });

    test('dont trigger T1046 on the 10th Firewall_Deny over 1 minute', async () => {
        const assetId = 'asset-scan-2';
        const log = { event_type: 'Firewall_Deny' };

        for (let i = 0; i < 9; i++) {
            await correlationEngine.evaluate({ ...log, _id: `log-scan-${i}` }, assetId);
        }
        expect(incidentService.createOrDedupeSystemIncident).not.toHaveBeenCalled();
        jest.advanceTimersByTime(61 * 1000);
        await correlationEngine.evaluate({ ...log, _id: `log-scan-9` }, assetId);
        expect(incidentService.createOrDedupeSystemIncident).not.toHaveBeenCalled();
    });
});
