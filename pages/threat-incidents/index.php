<?php
$page_title = 'Threat Incidents';
require_once __DIR__ . '/../../core/Auth.php';
require_once __DIR__ . '/../../core/Database.php';
require_once __DIR__ . '/../../core/ThreatCorrelationEngine.php';
require_once __DIR__ . '/../../includes/components/components.php';

Auth::requireAuth();

$incidentId = (int)($_GET['id'] ?? 0);
$companyId = Auth::user()['company_id'] ?? 'nexgen';
$incident = null;
$incidents = [];

if ($incidentId > 0) {
    $incident = ThreatCorrelationEngine::getIncidentDetails($incidentId, $companyId);
} else {
    $incidents = ThreatCorrelationEngine::getActiveIncidents($companyId, 20);
}

$heatmap = ThreatCorrelationEngine::getMitreHeatmap($companyId);

require __DIR__ . '/../../includes/layout/header.php';
?>
<link rel="stylesheet" href="<?= base_url('assets/css/advanced-features.css') ?>">
<script src="<?= base_url('assets/js/threat-timeline.js') ?>"></script>
<script src="<?= base_url('assets/js/mitre-heatmap.js') ?>"></script>

<?= breadcrumb([
    ['label' => 'Intelligence', 'url' => '#'],
    ['label' => 'Threat Incidents', 'url' => base_url('pages/threat-incidents/index.php')],
    $incident ? ['label' => '#' . $incidentId] : null
]) ?>

<div class="page-header">
    <div>
        <div class="eyebrow">Autonomous Threat Correlation</div>
        <h1><?= $incident ? h($incident['incident_type']) : 'Active Threat Incidents' ?></h1>
    </div>
</div>

<?php if ($incident): ?>
    <div class="bento">
        <div class="cerb-card span-8">
            <div class="flex-between mb-24">
                <div>
                    <div class="eyebrow">Incident Timeline</div>
                    <h3 style="margin:0">Event Sequence</h3>
                </div>
                <?= severity_badge($incident['severity']) ?>
            </div>
            
            <div id="timeline-container"></div>
            
            <script>
                document.addEventListener('DOMContentLoaded', () => {
                    const data = <?= json_encode($incident) ?>;
                    const visualizer = new ThreatTimelineVisualizer('timeline-container');
                    visualizer.renderIncident(data);
                });
            </script>
        </div>
        
        <div class="span-4">
            <div class="cerb-card mb-24">
                <div class="eyebrow">Details</div>
                <div class="mt-16">
                    <div class="mb-16">
                        <div class="text-muted" style="font-size:12px;text-transform:uppercase;">Project</div>
                        <div style="font-weight:600"><?= h($incident['project_name']) ?></div>
                    </div>
                    <div class="mb-16">
                        <div class="text-muted" style="font-size:12px;text-transform:uppercase;">First Seen</div>
                        <div><?= h($incident['first_seen']) ?></div>
                    </div>
                    <div class="mb-16">
                        <div class="text-muted" style="font-size:12px;text-transform:uppercase;">Confidence</div>
                        <div class="confidence-badge confidence-high mt-8" style="display:inline-flex;">
                            <span class="score"><?= $incident['confidence_score'] ?>%</span>
                        </div>
                    </div>
                </div>
            </div>
            
            <div class="cerb-card">
                <div class="eyebrow">Status Management</div>
                <form method="post" action="<?= base_url('api/incident_details.php?id='.$incidentId) ?>" id="status-form" class="mt-16">
                    <div class="field">
                        <select name="status" class="select">
                            <option value="active" <?= $incident['status'] === 'active' ? 'selected' : '' ?>>Active</option>
                            <option value="investigating" <?= $incident['status'] === 'investigating' ? 'selected' : '' ?>>Investigating</option>
                            <option value="resolved" <?= $incident['status'] === 'resolved' ? 'selected' : '' ?>>Resolved</option>
                            <option value="false_alarm" <?= $incident['status'] === 'false_alarm' ? 'selected' : '' ?>>False Alarm</option>
                        </select>
                    </div>
                    <button type="button" class="btn btn-primary btn-block" onclick="updateStatus()">Update Status</button>
                </form>
                <script>
                    async function updateStatus() {
                        const select = document.querySelector('#status-form select');
                        const res = await fetch('<?= base_url('api/incident_details.php?id='.$incidentId) ?>', {
                            method: 'POST',
                            headers: {'Content-Type':'application/json'},
                            body: JSON.stringify({
                                status: select.value,
                                csrf_token: '<?= Auth::generateCSRF() ?>'
                            })
                        });
                        if (res.ok) window.location.reload();
                    }
                </script>
            </div>
        </div>
    </div>
<?php else: ?>
    <div class="bento mb-32">
        <div class="cerb-card span-12">
            <div class="eyebrow">MITRE ATT&CK Tactics Detected (Active Incidents)</div>
            <div id="mitre-heatmap" class="mt-16"></div>
            <script>
                document.addEventListener('DOMContentLoaded', () => {
                    const heatmap = new MitreHeatmap('mitre-heatmap');
                    heatmap.render(<?= json_encode($heatmap) ?>);
                });
            </script>
        </div>
    </div>

    <div class="cerb-card">
        <div class="eyebrow">Correlated Incidents</div>
        <?php if (empty($incidents)): ?>
            <div class="empty" style="padding:40px 20px;">
                <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path></svg>
                <h4 class="mt-16">No Active Incidents</h4>
                <p>The correlation engine has not detected any multi-stage attack patterns.</p>
            </div>
        <?php else: ?>
            <table class="cerb-table mt-16">
                <thead>
                    <tr>
                        <th>Incident Type</th>
                        <th>Project</th>
                        <th>Severity</th>
                        <th>Confidence</th>
                        <th>Last Activity</th>
                        <th>Status</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($incidents as $inc): ?>
                        <tr class="row-<?= $inc['severity'] ?>">
                            <td><a href="?id=<?= $inc['id'] ?>" style="font-weight:600;"><?= h($inc['incident_type']) ?></a></td>
                            <td class="text-muted"><?= h($inc['project_name']) ?></td>
                            <td><?= severity_badge($inc['severity']) ?></td>
                            <td>
                                <div class="confidence-badge confidence-<?= $inc['confidence_score'] > 80 ? 'high' : 'medium' ?>" style="padding:2px 8px;font-size:12px;background:transparent;border:none;">
                                    <span class="score" style="font-size:14px;"><?= $inc['confidence_score'] ?>%</span>
                                </div>
                            </td>
                            <td class="text-muted"><?= h($inc['last_updated']) ?></td>
                            <td><span class="badge badge-info"><?= ucfirst(str_replace('_', ' ', $inc['status'])) ?></span></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        <?php endif; ?>
    </div>
<?php endif; ?>

<?php require __DIR__ . '/../../includes/layout/footer.php'; ?>
