<?php
// core/ThreatCorrelationEngine.php — Correlate security events into attack chains with MITRE ATT&CK mapping.

require_once __DIR__ . '/Database.php';

class ThreatCorrelationEngine {

    // ── Built-in correlation patterns ───────────────────────────────────────
    private const CORRELATION_PATTERNS = [
        'ransomware_chain' => [
            'name'        => 'Ransomware Attack Chain',
            'incident_type'=> 'Suspected Ransomware Attack',
            'severity'    => 'critical',
            'events'      => ['scan_finding', 'code_change', 'file_access', 'deployment'],
            'time_window' => 120,
            'threshold'   => 75.0,
            'mitre'       => ['Initial Access', 'Execution', 'Impact'],
        ],
        'data_exfiltration' => [
            'name'         => 'Data Exfiltration Chain',
            'incident_type'=> 'Possible Data Exfiltration',
            'severity'     => 'critical',
            'events'       => ['scan_finding', 'auth_attempt', 'file_access'],
            'time_window'  => 180,
            'threshold'    => 80.0,
            'mitre'        => ['Initial Access', 'Privilege Escalation', 'Collection', 'Exfiltration'],
        ],
        'persistence' => [
            'name'         => 'Persistence Mechanism',
            'incident_type'=> 'Persistence Mechanism Detected',
            'severity'     => 'high',
            'events'       => ['scan_finding', 'code_change', 'auth_attempt'],
            'time_window'  => 240,
            'threshold'    => 70.0,
            'mitre'        => ['Persistence', 'Defense Evasion'],
        ],
        'supply_chain' => [
            'name'         => 'Supply Chain Compromise',
            'incident_type'=> 'Supply Chain Attack',
            'severity'     => 'critical',
            'events'       => ['scan_finding', 'code_change', 'build_failure'],
            'time_window'  => 60,
            'threshold'    => 85.0,
            'mitre'        => ['Initial Access', 'Execution'],
        ],
    ];

    // ── MITRE ATT&CK Tactics ───────────────────────────────────────────────
    private const MITRE_TACTICS = [
        'TA0001' => 'Initial Access',
        'TA0002' => 'Execution',
        'TA0003' => 'Persistence',
        'TA0004' => 'Privilege Escalation',
        'TA0005' => 'Defense Evasion',
        'TA0006' => 'Credential Access',
        'TA0007' => 'Discovery',
        'TA0008' => 'Lateral Movement',
        'TA0009' => 'Collection',
        'TA0010' => 'Exfiltration',
        'TA0011' => 'Command and Control',
        'TA0040' => 'Impact',
    ];

    /**
     * Ingest a new security event and check for correlations.
     */
    public static function ingestEvent(array $eventData, ?string $companyId = null): ?array {
        try {
            // Validate required fields
            $eventType = $eventData['event_type'] ?? null;
            $severity  = $eventData['severity'] ?? 'info';
            $timestamp = $eventData['timestamp'] ?? date('Y-m-d H:i:s');

            if (!$eventType) {
                throw new InvalidArgumentException('event_type is required.');
            }

            $projectId = $eventData['project_id'] ?? null;
            if ($projectId && $companyId) {
                $proj = Database::fetch("SELECT id FROM projects WHERE id=? AND company_id=?", [$projectId, $companyId]);
                if (!$proj) throw new Exception("Unauthorized project access.");
            }

            // Store the event
            Database::insert(
                "INSERT INTO security_events (event_type, project_id, severity, event_data, timestamp, source, user_id)
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    $eventType,
                    $eventData['project_id'] ?? null,
                    $severity,
                    json_encode($eventData['event_data'] ?? []),
                    $timestamp,
                    $eventData['source'] ?? null,
                    $eventData['user_id'] ?? null,
                ]
            );

            // Check for correlations if we have a project context
            $projectId = $eventData['project_id'] ?? null;
            if ($projectId) {
                $incident = self::checkCorrelations($projectId);
                if ($incident) return $incident;
            }

            return null;
        } catch (Exception $e) {
            error_log("ThreatCorrelationEngine::ingestEvent error: " . $e->getMessage());
            return null;
        }
    }

    /**
     * Analyze event stream for attack patterns within a project.
     */
    public static function correlateEvents(int $projectId, ?string $companyId = null, int $lookbackMinutes = 1440): array {
        try {
            $sql = "SELECT e.* FROM security_events e";
            $params = [$projectId];
            if ($companyId) {
                $sql .= " JOIN projects p ON p.id = e.project_id WHERE e.project_id = ? AND p.company_id = ?";
                $params[] = $companyId;
            } else {
                $sql .= " WHERE e.project_id = ?";
            }
            $sql .= " AND e.timestamp >= DATE_SUB(NOW(), INTERVAL ? MINUTE) ORDER BY e.timestamp ASC";
            $params[] = $lookbackMinutes;

            $events = Database::fetchAll($sql, $params);

            if (count($events) < 2) return [];

            $incidents = [];

            foreach (self::CORRELATION_PATTERNS as $patternKey => $pattern) {
                $matchedEvents = self::matchPattern($events, $pattern);
                if (!empty($matchedEvents)) {
                    $confidence = self::calculateIncidentConfidence($matchedEvents, $pattern);
                    if ($confidence >= $pattern['threshold']) {
                        $incident = self::createOrUpdateIncident($projectId, $pattern, $matchedEvents, $confidence);
                        if ($incident) $incidents[] = $incident;
                    }
                }
            }

            return $incidents;
        } catch (Exception $e) {
            error_log("ThreatCorrelationEngine::correlateEvents error: " . $e->getMessage());
            return [];
        }
    }

    /**
     * Check for correlations against all known patterns.
     */
    private static function checkCorrelations(int $projectId): ?array {
        foreach (self::CORRELATION_PATTERNS as $pattern) {
            $events = Database::fetchAll(
                "SELECT * FROM security_events
                 WHERE project_id = ? AND timestamp >= DATE_SUB(NOW(), INTERVAL ? MINUTE)
                 ORDER BY timestamp ASC",
                [$projectId, $pattern['time_window']]
            );

            $matched = self::matchPattern($events, $pattern);
            if (!empty($matched)) {
                $confidence = self::calculateIncidentConfidence($matched, $pattern);
                if ($confidence >= $pattern['threshold']) {
                    return self::createOrUpdateIncident($projectId, $pattern, $matched, $confidence);
                }
            }
        }
        return null;
    }

    /**
     * Match events against a correlation pattern.
     */
    private static function matchPattern(array $events, array $pattern): array {
        $required = $pattern['events'];
        $matched  = [];
        $found    = [];

        foreach ($events as $event) {
            $eType = $event['event_type'];
            if (in_array($eType, $required, true) && !in_array($eType, $found, true)) {
                $found[]   = $eType;
                $matched[] = $event;
            }
        }

        // Require at least 2 of the pattern events to match
        return count($found) >= min(2, count($required)) ? $matched : [];
    }

    /**
     * Create or update a threat incident from correlated events.
     */
    private static function createOrUpdateIncident(int $projectId, array $pattern, array $events, float $confidence): ?array {
        try {
            // Check for existing active incident of this type
            $existing = Database::fetch(
                "SELECT id FROM threat_incidents
                 WHERE project_id = ? AND incident_type = ? AND status IN ('active','investigating')
                 ORDER BY first_seen DESC LIMIT 1",
                [$projectId, $pattern['incident_type']]
            );

            $eventChain = array_map(function ($e) {
                return [
                    'id'        => (int)$e['id'],
                    'type'      => $e['event_type'],
                    'severity'  => $e['severity'],
                    'timestamp' => $e['timestamp'],
                    'data'      => json_decode($e['event_data'], true),
                    'source'    => $e['source'] ?? '',
                ];
            }, $events);

            $timeline = self::generateTimeline($eventChain);
            $now = date('Y-m-d H:i:s');

            if ($existing) {
                Database::execute(
                    "UPDATE threat_incidents SET event_chain = ?, confidence_score = ?, timeline_visualization = ?, last_updated = ? WHERE id = ?",
                    [json_encode($eventChain), $confidence, json_encode($timeline), $now, (int)$existing['id']]
                );
                $incidentId = (int)$existing['id'];
            } else {
                $firstSeen = $events[0]['timestamp'] ?? $now;
                $incidentId = Database::insert(
                    "INSERT INTO threat_incidents (project_id, incident_type, severity, confidence_score, event_chain, mitre_tactics, timeline_visualization, status, first_seen, last_updated)
                     VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)",
                    [
                        $projectId,
                        $pattern['incident_type'],
                        $pattern['severity'],
                        $confidence,
                        json_encode($eventChain),
                        json_encode($pattern['mitre']),
                        json_encode($timeline),
                        $firstSeen,
                        $now,
                    ]
                );
            }

            return [
                'id'            => $incidentId,
                'incident_type' => $pattern['incident_type'],
                'severity'      => $pattern['severity'],
                'confidence'    => $confidence,
                'event_count'   => count($eventChain),
                'mitre_tactics' => $pattern['mitre'],
                'status'        => 'active',
            ];
        } catch (Exception $e) {
            error_log("ThreatCorrelationEngine::createOrUpdateIncident error: " . $e->getMessage());
            return null;
        }
    }

    /**
     * Calculate incident confidence based on matched events and rule.
     */
    private static function calculateIncidentConfidence(array $events, array $pattern): float {
        $totalRequired = count($pattern['events']);
        $totalMatched  = count($events);
        $matchRatio    = $totalMatched / max($totalRequired, 1);

        // Base confidence from match ratio
        $confidence = $matchRatio * 80;

        // Severity boost
        foreach ($events as $e) {
            if (($e['severity'] ?? '') === 'critical') $confidence += 5;
            elseif (($e['severity'] ?? '') === 'high')   $confidence += 3;
        }

        // Time proximity boost (events closer together = higher confidence)
        if ($totalMatched >= 2) {
            $first = strtotime($events[0]['timestamp'] ?? 'now');
            $last  = strtotime($events[$totalMatched - 1]['timestamp'] ?? 'now');
            $spanMinutes = max(1, abs($last - $first) / 60);
            if ($spanMinutes < 30) $confidence += 10;
            elseif ($spanMinutes < 60) $confidence += 5;
        }

        return min(100, round($confidence, 2));
    }

    /**
     * Generate timeline visualization data.
     */
    public static function generateTimeline(array $eventChain): array {
        $timelineEntries = [];
        $colors = [
            'critical' => '#E03875',
            'high'     => '#F59E0B',
            'medium'   => '#5e8eff',
            'low'      => '#00CA8E',
            'info'     => '#656a76',
        ];
        $icons = [
            'scan_finding'  => '🔍',
            'build_failure' => '🏗️',
            'auth_attempt'  => '🔑',
            'file_access'   => '📂',
            'code_change'   => '💻',
            'deployment'    => '🚀',
        ];

        foreach ($eventChain as $i => $event) {
            $severity = $event['severity'] ?? 'info';
            $type     = $event['type'] ?? 'unknown';
            $timelineEntries[] = [
                'index'     => $i,
                'timestamp' => $event['timestamp'] ?? '',
                'type'      => $type,
                'severity'  => $severity,
                'color'     => $colors[$severity] ?? $colors['info'],
                'icon'      => $icons[$type] ?? '⚡',
                'label'     => ucfirst(str_replace('_', ' ', $type)),
                'data'      => $event['data'] ?? [],
            ];
        }

        return $timelineEntries;
    }

    /**
     * Get active incidents for the dashboard.
     */
    public static function getActiveIncidents(string $companyId, int $limit = 5): array {
        try {
            return Database::fetchAll(
                "SELECT ti.*, p.name AS project_name
                 FROM threat_incidents ti
                 JOIN projects p ON p.id = ti.project_id
                 WHERE ti.status IN ('active','investigating') AND p.company_id = ?
                 ORDER BY FIELD(ti.severity,'critical','high','medium','low'), ti.last_updated DESC
                 LIMIT ?",
                [$companyId, $limit]
            );
        } catch (Exception $e) {
            error_log("ThreatCorrelationEngine::getActiveIncidents error: " . $e->getMessage());
            return [];
        }
    }

    /**
     * Get full incident details by ID.
     */
    public static function getIncidentDetails(int $incidentId, ?string $companyId = null): ?array {
        try {
            $sql = "SELECT ti.*, p.name AS project_name
                 FROM threat_incidents ti
                 JOIN projects p ON p.id = ti.project_id
                 WHERE ti.id = ?";
            $params = [$incidentId];
            
            if ($companyId !== null) {
                $sql .= " AND p.company_id = ?";
                $params[] = $companyId;
            }
            
            $incident = Database::fetch($sql, $params);
            if (!$incident) return null;

            $incident['event_chain']            = json_decode($incident['event_chain'], true);
            $incident['mitre_tactics']          = json_decode($incident['mitre_tactics'], true);
            $incident['timeline_visualization'] = json_decode($incident['timeline_visualization'], true);

            return $incident;
        } catch (Exception $e) {
            error_log("ThreatCorrelationEngine::getIncidentDetails error: " . $e->getMessage());
            return null;
        }
    }

    /**
     * Update incident status.
     */
    public static function updateStatus(int $incidentId, string $status, ?int $assignedTo = null, ?string $companyId = null): bool {
        try {
            $valid = ['active', 'investigating', 'resolved', 'false_alarm'];
            if (!in_array($status, $valid, true)) return false;

            $params = [$status, date('Y-m-d H:i:s')];
            $sql = "UPDATE threat_incidents ti";
            if ($companyId) {
                $sql .= " JOIN projects p ON p.id = ti.project_id";
            }
            $sql .= " SET ti.status = ?, ti.last_updated = ?";
            
            if ($assignedTo !== null) {
                $sql .= ", ti.assigned_to = ?";
                $params[] = $assignedTo;
            }
            
            $sql .= " WHERE ti.id = ?";
            $params[] = $incidentId;

            if ($companyId) {
                $sql .= " AND p.company_id = ?";
                $params[] = $companyId;
            }

            return Database::execute($sql, $params) > 0;
        } catch (Exception $e) {
            error_log("ThreatCorrelationEngine::updateStatus error: " . $e->getMessage());
            return false;
        }
    }

    /**
     * Get MITRE ATT&CK heatmap data across all active incidents.
     */
    public static function getMitreHeatmap(string $companyId): array {
        try {
            $incidents = Database::fetchAll(
                "SELECT ti.mitre_tactics, ti.severity 
                 FROM threat_incidents ti
                 JOIN projects p ON p.id = ti.project_id
                 WHERE ti.status IN ('active','investigating') AND p.company_id = ?",
                [$companyId]
            );

            $heatmap = [];
            foreach (self::MITRE_TACTICS as $id => $name) {
                $heatmap[$name] = ['id' => $id, 'count' => 0, 'max_severity' => 'low'];
            }

            foreach ($incidents as $inc) {
                $tactics = json_decode($inc['mitre_tactics'] ?? '[]', true);
                if (!is_array($tactics)) continue;
                foreach ($tactics as $tactic) {
                    if (isset($heatmap[$tactic])) {
                        $heatmap[$tactic]['count']++;
                        // Upgrade severity
                        $sevOrder = ['low' => 0, 'medium' => 1, 'high' => 2, 'critical' => 3];
                        $current = $sevOrder[$heatmap[$tactic]['max_severity']] ?? 0;
                        $incoming = $sevOrder[$inc['severity']] ?? 0;
                        if ($incoming > $current) $heatmap[$tactic]['max_severity'] = $inc['severity'];
                    }
                }
            }

            return $heatmap;
        } catch (Exception $e) {
            error_log("ThreatCorrelationEngine::getMitreHeatmap error: " . $e->getMessage());
            return [];
        }
    }
}
