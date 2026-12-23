import type { AlertItem } from '../../services/api.service';

export type EvidenceCategory = 'lateral' | 'baseline' | 'ml' | 'info';

export interface ForensicEvidenceCard {
  category: EvidenceCategory;
  categoryLabel: string;
  title: string;
  observed: string;
  meaning: string;
  check: string;
  raw: string;
}

export interface ScoreContribution {
  label: string;
  subtitle: string;
  rawText: string;
  points: number;
  maxPoints: number;
  pct: number;
  tone: 'ml' | 'baseline' | 'lateral';
  flagged: boolean;
}

export interface AlertBreakdown {
  summary: string;
  cards: ForensicEvidenceCard[];
  contributions: ScoreContribution[];
  hasLegacyDelta: boolean;
  formattedCreated: string;
  formattedEventTime: string;
}

const KNOWN_PORTS: Record<number, { service: string; note: string }> = {
  21: { service: 'FTP', note: 'unencrypted file transfer' },
  22: { service: 'SSH', note: 'remote Linux/network shell access' },
  23: { service: 'Telnet', note: 'unencrypted remote terminal' },
  53: { service: 'DNS', note: 'domain name resolution' },
  80: { service: 'HTTP', note: 'standard web traffic' },
  88: { service: 'Kerberos', note: 'Windows/AD authentication tickets' },
  135: { service: 'MSRPC', note: 'Windows remote procedure calls (often used for WMI)' },
  139: { service: 'NetBIOS', note: 'legacy Windows file/session sharing' },
  389: { service: 'LDAP', note: 'Active Directory directory queries' },
  443: { service: 'HTTPS', note: 'encrypted web traffic' },
  445: { service: 'SMB', note: 'Windows file sharing and remote admin shares' },
  636: { service: 'LDAPS', note: 'encrypted Active Directory queries' },
  1433: { service: 'MSSQL', note: 'Microsoft SQL Server database' },
  3306: { service: 'MySQL', note: 'MySQL database access' },
  3389: { service: 'RDP', note: 'Windows Remote Desktop control' },
  5432: { service: 'PostgreSQL', note: 'PostgreSQL database access' },
  5985: { service: 'WinRM HTTP', note: 'Windows remote PowerShell/management' },
  5986: { service: 'WinRM HTTPS', note: 'encrypted Windows remote management' },
  6379: { service: 'Redis', note: 'in-memory data store' },
  8080: { service: 'HTTP-Alt', note: 'alternate web/proxy service' },
};

const METRIC_LABELS: Record<string, { label: string; meaning: string; check: string }> = {
  Connection_Count_15m: {
    label: '15-Min Connection Spike',
    meaning: 'This device opened far more connections in a 15-minute window than it normally does.',
    check: 'Look for scanning tools, runaway scripts, or automated lateral-movement activity.',
  },
  Unique_Destinations_15m: {
    label: 'Unusual Destination Spread',
    meaning: 'This host contacted many more unique IP addresses within 15 minutes than its normal baseline.',
    check: 'Review the list of contacted hosts to confirm whether a maintenance job or sweep occurred.',
  },
  Unique_Ports_15m: {
    label: 'Unusual Port Spread',
    meaning: 'This host probed or used significantly more distinct destination ports than normal in 15 minutes.',
    check: 'Check for port scanning or service discovery from this source IP.',
  },
  Internal_Connection_Count_15m: {
    label: 'Elevated Internal Traffic',
    meaning: 'East-west traffic from this host to other internal systems rose sharply above its normal range.',
    check: 'Verify whether internal host-to-host access matches expected user or server duties.',
  },
  Connection_Frequency_15m: {
    label: 'High Connection Rate',
    meaning: 'Connections occurred at a much faster pace per second than this device usually generates.',
    check: 'Confirm whether bulk transfers, scripts, or automated probing ran at this timestamp.',
  },
  Average_Bytes_15m: {
    label: 'Unusual Data Volume',
    meaning: 'Average bytes transferred per flow differed sharply from what this host typically sends or receives.',
    check: 'Inspect flow sizes for large transfers, staging, or unusual data movement.',
  },
  Average_Flow_Duration_15m: {
    label: 'Unusual Session Duration',
    meaning: 'Sessions stayed open much longer (or ended faster) than this host normally exhibits.',
    check: 'Look for persistent remote shells, tunnels, or repeated failed handshakes.',
  },
};

function portInfo(portNum: number): { label: string; note: string } {
  const known = KNOWN_PORTS[portNum];
  if (!known) {
    return { label: `Port ${portNum}`, note: 'an uncommon service port for this host' };
  }
  return { label: `Port ${portNum} (${known.service})`, note: `${known.service} — ${known.note}` };
}

function fmtNum(raw: string): string {
  const n = Number(raw);
  if (!Number.isFinite(n)) return raw;
  return Number.isInteger(n) ? String(n) : n.toFixed(1).replace(/\.0$/, '');
}

export function parseForensicReason(raw: string): ForensicEvidenceCard {
  const text = (raw || '').trim();
  let m: RegExpMatchArray | null;

  // 1. Baseline: never contacted destination
  m = text.match(/^Destination\s+(\S+)\s+was never contacted during the baseline period\.?$/i);
  if (m) {
    const ip = m[1];
    return {
      category: 'baseline',
      categoryLabel: 'Host Baseline',
      title: 'First-Time Destination Contacted',
      observed: `Target ${ip}`,
      meaning: `This source host had no history of communicating with ${ip} during its normal baseline period. Attackers moving inside a network typically reach out to unfamiliar internal machines.`,
      check: `Confirm whether ${ip} is a valid new server or peer this user/host should legitimately reach.`,
      raw: text,
    };
  }

  // 2. Baseline: unusual port
  m = text.match(/^Port\s+(\d+)\s+is unusual for this host\.?$/i);
  if (m) {
    const portNum = Number(m[1]);
    const info = portInfo(portNum);
    const isAdmin = [22, 23, 88, 135, 139, 445, 3389, 5985, 5986].includes(portNum);
    return {
      category: isAdmin ? 'lateral' : 'baseline',
      categoryLabel: isAdmin ? 'Remote Access Port' : 'Host Baseline',
      title: isAdmin ? `Unusual Admin Port: ${info.label}` : `Unusual Service Port: ${info.label}`,
      observed: info.label,
      meaning: isAdmin
        ? `This host normally does not use ${info.note}. Unfamiliar administrative ports are commonly used for remote execution and lateral movement.`
        : `This host did not typically use ${info.note} in its baseline traffic, which signals a new service or behavior change.`,
      check: isAdmin
        ? `Check authentication and remote-execution logs on the destination for port ${portNum} access.`
        : `Verify whether a new application or scheduled task started using port ${portNum}.`,
      raw: text,
    };
  }

  // 3. Baseline: high east-west lateral traffic
  m = text.match(/^High East-West lateral traffic:\s*([\d.]+)\s+internal connections\s*\(normally\s*([\d.]+)\)\.?$/i);
  if (m) {
    return {
      category: 'baseline',
      categoryLabel: 'Host Baseline',
      title: 'Spike in Internal (East-West) Traffic',
      observed: `${fmtNum(m[1])} vs ${fmtNum(m[2])} normal`,
      meaning: `In the same 15-minute window, this host made ${fmtNum(m[1])} connections to internal machines instead of its typical ${fmtNum(m[2])}. Rising east-west traffic often indicates internal probing or spreading.`,
      check: 'Compare the contacted internal IPs to see if traffic spread to unrelated workstations or servers.',
      raw: text,
    };
  }

  // 4. Baseline: connection count spike
  m = text.match(/^Connection count\s*\(([\d.]+)\)\s*is exceptionally high compared to normal\s*\(([\d.]+)\)\.?$/i);
  if (m) {
    return {
      category: 'baseline',
      categoryLabel: 'Host Baseline',
      title: 'Unusually High Connection Volume',
      observed: `${fmtNum(m[1])} vs ${fmtNum(m[2])} normal`,
      meaning: `The host opened ${fmtNum(m[1])} connections in 15 minutes compared to a baseline of ${fmtNum(m[2])}, a strong burst beyond normal activity.`,
      check: 'Check running processes or scheduled jobs on the source host at this timestamp.',
      raw: text,
    };
  }

  // 5. Baseline: fan-out unique destinations
  m = text.match(/^Fan-out behavior:\s*contacting\s*([\d.]+)\s+unique destinations\s*\(normally\s*([\d.]+)\)\.?$/i);
  if (m) {
    return {
      category: 'baseline',
      categoryLabel: 'Host Baseline',
      title: 'Fan-Out to Many Destinations',
      observed: `${fmtNum(m[1])} hosts vs ${fmtNum(m[2])} normal`,
      meaning: `This host reached out to ${fmtNum(m[1])} distinct devices instead of its normal ${fmtNum(m[2])}. Broad fan-out can indicate discovery scanning or multi-host pivoting.`,
      check: 'Review the distinct destination IPs and verify whether bulk outreach was authorized.',
      raw: text,
    };
  }

  // 6. Baseline: generic metric deviation
  m = text.match(/^([A-Za-z0-9_]+)\s*\(([\d.]+)\)\s*deviated significantly from baseline median\s*\(([\d.]+)\)\.?$/i);
  if (m) {
    const meta = METRIC_LABELS[m[1]];
    return {
      category: 'baseline',
      categoryLabel: 'Host Baseline',
      title: meta ? meta.label : `Unusual ${m[1].replace(/_/g, ' ')}`,
      observed: `${fmtNum(m[2])} vs ${fmtNum(m[3])} median`,
      meaning: meta
        ? `${meta.meaning} Observed ${fmtNum(m[2])} vs typical median ${fmtNum(m[3])}.`
        : `${m[1].replace(/_/g, ' ')} moved far outside this host's normal baseline (${fmtNum(m[2])} vs ${fmtNum(m[3])}).`,
      check: meta ? meta.check : 'Compare this window against neighboring normal traffic for the same host.',
      raw: text,
    };
  }

  // 7. Lateral Movement: East-West Pivot
  m = text.match(/^East-West Pivot:\s*Contacted\s+(\d+)\s+new internal destinations simultaneously\.?$/i);
  if (m) {
    return {
      category: 'lateral',
      categoryLabel: 'Lateral Movement',
      title: 'Simultaneous Pivot to New Internal Hosts',
      observed: `${m[1]} new internal hosts`,
      meaning: `Within a single 15-minute window, this device communicated with ${m[1]} brand-new internal hosts it had not contacted before. Multi-target internal expansion is a hallmark lateral-movement signal.`,
      check: 'Trace all newly contacted internal IPs in Network Topology or CSV Analysis for follow-on hops.',
      raw: text,
    };
  }

  // 8. Lateral Movement: Administrative pivoting vector
  m = text.match(/^Administrative pivoting vector:\s*unusual internal communication targeting port\s+(\d+)\.?$/i);
  if (m) {
    const info = portInfo(Number(m[1]));
    return {
      category: 'lateral',
      categoryLabel: 'Lateral Movement',
      title: `Admin Pivoting Attempt (${info.label})`,
      observed: info.label,
      meaning: `Unusual internal traffic targeted ${info.note}. Combined with other signals, this suggests possible remote administration or credential-based pivoting.`,
      check: `Inspect login events (successes and failures) and remote commands on the target host.`,
      raw: text,
    };
  }

  // 9. Lateral Movement: rapid increase internal connections
  m = text.match(/^Rapid increase in internal connections\s*\((\d+)\s*vs normal\s*(\d+)\)\.?$/i);
  if (m) {
    return {
      category: 'lateral',
      categoryLabel: 'Lateral Movement',
      title: 'Rapid Surge in Internal Connections',
      observed: `${m[1]} vs ${m[2]} normal`,
      meaning: `Internal host-to-host connections jumped to ${m[1]} (normally ${m[2]}), passing the lateral-movement burst threshold.`,
      check: 'Check whether this burst coincided with failed logins, SMB access, or remote scripts.',
      raw: text,
    };
  }

  // 10. Lateral Movement: destination diversity sweeping
  m = text.match(/^High destination diversity ratio\s*\(([\d.]+)\),\s*indicative of network sweeping\.?$/i);
  if (m) {
    const pct = Math.round(Number(m[1]) * 100);
    return {
      category: 'lateral',
      categoryLabel: 'Lateral Movement',
      title: 'Network Sweeping Pattern',
      observed: `${pct}% unique targets`,
      meaning: `About ${pct}% of this host's recent connections went to different destinations rather than repeating usual servers — consistent with scanning or host discovery.`,
      check: 'Look for short, low-byte connections across sequential IP addresses.',
      raw: text,
    };
  }

  // 11. Lateral Movement: connection burst
  m = text.match(/^Connection burst:\s*(\d+)\s+total connections\s*\(usually\s*(\d+)\)\.?$/i);
  if (m) {
    return {
      category: 'lateral',
      categoryLabel: 'Lateral Movement',
      title: 'Extreme Connection Burst',
      observed: `${m[1]} vs ${m[2]} usual`,
      meaning: `Total traffic surged to ${m[1]} connections in 15 minutes (well above the usual ${m[2]}), amplifying lateral-movement risk.`,
      check: 'Confirm if automated scanning, backup jobs, or compromised software triggered the spike.',
      raw: text,
    };
  }

  // 12. ML anomaly detector
  if (/structural aberration|ml anomaly/i.test(text)) {
    return {
      category: 'ml',
      categoryLabel: 'ML Anomaly',
      title: 'Unusual Multi-Feature Traffic Pattern',
      observed: 'Isolation Forest outlier',
      meaning: 'The unsupervised Isolation Forest model compares 10 behavioral features together (volume, fan-out, ports, internal ratio, duration, bytes). This flow stood far apart from normal learned patterns.',
      check: 'Treat ML outliers as corroborating evidence — inspect alongside the baseline and lateral-movement findings above.',
      raw: text,
    };
  }

  // 13. Cold-start / missing baseline
  if (/no historical baseline/i.test(text)) {
    return {
      category: 'info',
      categoryLabel: 'Baseline Note',
      title: 'No Prior Host History',
      observed: 'Cold-start host',
      meaning: 'This source IP had no saved historical baseline yet, so baseline comparison rules could not evaluate whether its behavior changed.',
      check: 'Verify whether this is a newly added device or DHCP lease before escalating.',
      raw: text,
    };
  }

  // Safe fallback for any unrecognized backend string (verbatim, never dropped)
  return {
    category: 'info',
    categoryLabel: 'Detection Note',
    title: 'Additional Evidence Recorded',
    observed: 'Backend signal',
    meaning: text,
    check: 'Review the host connection details and raw log message below.',
    raw: text,
  };
}

function formatReadableTimestamp(value: string): string {
  if (!value) return 'N/A';
  const parsed = new Date(value.includes('T') ? value : value.replace(' ', 'T'));
  if (Number.isNaN(parsed.getTime())) return value;
  return parsed.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export function buildAlertBreakdown(alert: AlertItem): AlertBreakdown {
  const rawReasons = Array.isArray(alert.Reasons) ? alert.Reasons : [];
  const cards = rawReasons.map(parseForensicReason);

  const mlFlagged = Boolean(alert.Anomaly_Score);
  const mlPts = mlFlagged ? 20.0 : 0.0;
  const behRaw = Number(alert.Behavioral_Score) || 0;
  const behPts = Math.min(100, (behRaw / 20.0) * 100) * 0.3;
  const lmRaw = Number(alert.Lateral_Movement_Score) || 0;
  const lmPts = Math.min(100, (lmRaw / 60.0) * 100) * 0.5;
  const computedSum = Number((mlPts + behPts + lmPts).toFixed(1));
  const hasLegacyDelta = Math.abs(computedSum - (Number(alert.Risk_Score) || 0)) > 0.6;

  const contributions: ScoreContribution[] = [
    {
      label: 'Isolation Forest',
      subtitle: '20% weight · ML outlier',
      rawText: mlFlagged ? 'DETECTED' : 'CLEAN',
      points: Number(mlPts.toFixed(1)),
      maxPoints: 20,
      pct: mlFlagged ? 100 : 0,
      tone: 'ml',
      flagged: mlFlagged,
    },
    {
      label: 'Behavioral Baseline',
      subtitle: '30% weight · Host change',
      rawText: `${behRaw} / 20`,
      points: Number(behPts.toFixed(1)),
      maxPoints: 30,
      pct: Math.min(100, (behPts / 30) * 100),
      tone: 'baseline',
      flagged: behRaw >= 7,
    },
    {
      label: 'Lateral Movement',
      subtitle: '50% weight · Pivot signals',
      rawText: `${lmRaw} / 60`,
      points: Number(lmPts.toFixed(1)),
      maxPoints: 50,
      pct: Math.min(100, (lmPts / 50) * 100),
      tone: 'lateral',
      flagged: lmRaw >= 25,
    },
  ];

  const latCount = cards.filter((c) => c.category === 'lateral').length;
  const baseCount = cards.filter((c) => c.category === 'baseline').length;
  const parts: string[] = [];
  if (baseCount > 0) parts.push(`${baseCount} baseline deviation${baseCount === 1 ? '' : 's'}`);
  if (latCount > 0) parts.push(`${latCount} lateral-movement/admin signal${latCount === 1 ? '' : 's'}`);
  if (mlFlagged) parts.push('an Isolation Forest ML outlier');

  const summary =
    parts.length > 0
      ? `Host ${alert.Source_IP} contacted ${alert.Destination_IP}, triggering ${joinNatural(parts)}. Combined, these produced a ${alert.Risk_Level} risk score of ${alert.Risk_Score}/100.`
      : `Host ${alert.Source_IP} contacted ${alert.Destination_IP} and received a ${alert.Risk_Level} risk score of ${alert.Risk_Score}/100.`;

  return {
    summary,
    cards,
    contributions,
    hasLegacyDelta,
    formattedCreated: formatReadableTimestamp(alert.Created_Timestamp),
    formattedEventTime: alert.Event_Timestamp || 'N/A',
  };
}

function joinNatural(items: string[]): string {
  if (items.length === 1) return items[0];
  if (items.length === 2) return `${items[0]} and ${items[1]}`;
  return `${items.slice(0, -1).join(', ')}, and ${items[items.length - 1]}`;
}
