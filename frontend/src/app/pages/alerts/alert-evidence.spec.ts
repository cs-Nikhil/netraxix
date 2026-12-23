import { describe, expect, it } from 'vitest';
import { buildAlertBreakdown, parseForensicReason } from './alert-evidence';
import type { AlertItem } from '../../services/api.service';

describe('alert-evidence', () => {
  it('explains the exact reasons shown on lateral-movement alerts', () => {
    const dest = parseForensicReason('Destination 192.168.1.49 was never contacted during the baseline period.');
    expect(dest.category).toBe('baseline');
    expect(dest.observed).toBe('Target 192.168.1.49');

    const port = parseForensicReason('Port 5985 is unusual for this host.');
    expect(port.category).toBe('lateral');
    expect(port.title).toContain('WinRM HTTP');

    const ew = parseForensicReason('High East-West lateral traffic: 3.0 internal connections (normally 0.0).');
    expect(ew.category).toBe('baseline');
    expect(ew.observed).toBe('3 vs 0 normal');

    const pivot = parseForensicReason('East-West Pivot: Contacted 3 new internal destinations simultaneously.');
    expect(pivot.category).toBe('lateral');
    expect(pivot.observed).toBe('3 new internal hosts');

    const ml = parseForensicReason('ML anomaly detector flagged structural aberration.');
    expect(ml.category).toBe('ml');
    expect(ml.observed).toBe('Isolation Forest outlier');
  });

  it('matches RiskScorer weighted contributions and falls back safely for unknown messages', () => {
    const sample: AlertItem = {
      Alert_ID: 'faf31b48-1cc1-4ba2-9f8c-fc31ec86014e',
      Event_Timestamp: '2026-09-10 16:21:00',
      Source_IP: '192.168.1.20',
      Destination_IP: '192.168.1.49',
      Alert_Type: 'Potential Lateral Movement',
      Risk_Score: 50.2,
      Risk_Level: 'HIGH',
      Anomaly_Score: true,
      Behavioral_Score: 9,
      Lateral_Movement_Score: 20,
      Reasons: [
        'Destination 192.168.1.49 was never contacted during the baseline period.',
        'Port 5985 is unusual for this host.',
        'High East-West lateral traffic: 3.0 internal connections (normally 0.0).',
        'East-West Pivot: Contacted 3 new internal destinations simultaneously.',
        'ML anomaly detector flagged structural aberration.',
        'Custom future rule output.',
      ],
      Status: 'NEW',
      Created_Timestamp: '2026-10-03T03:58:57.788459+00:00',
    };

    const breakdown = buildAlertBreakdown(sample);
    expect(breakdown.contributions.map((c) => c.points)).toEqual([20, 13.5, 16.7]);
    expect(breakdown.hasLegacyDelta).toBe(false);
    expect(breakdown.formattedCreated).toBe('2026-10-03 03:58:57 UTC');
    expect(breakdown.cards).toHaveLength(6);
    expect(breakdown.cards[5].category).toBe('info');
    expect(breakdown.cards[5].meaning).toBe('Custom future rule output.');
    expect(breakdown.summary).toContain('192.168.1.20');
    expect(breakdown.summary).toContain('50.2/100');
  });

  it('flags historical alerts whose total differs from current weights', () => {
    const legacy: AlertItem = {
      Alert_ID: 'legacy-1',
      Event_Timestamp: '2026-09-10 10:00:00',
      Source_IP: '192.168.1.10',
      Destination_IP: '192.168.1.2',
      Alert_Type: 'Behavioral Anomaly',
      Risk_Score: 30,
      Risk_Level: 'MEDIUM',
      Anomaly_Score: true,
      Behavioral_Score: 0,
      Lateral_Movement_Score: 0,
      Reasons: ['ML anomaly detector flagged structural aberration.'],
      Status: 'NEW',
      Created_Timestamp: '2026-10-03T03:58:57Z',
    };

    const breakdown = buildAlertBreakdown(legacy);
    expect(breakdown.hasLegacyDelta).toBe(true);
    expect(breakdown.contributions[0].points).toBe(20);
  });
});
