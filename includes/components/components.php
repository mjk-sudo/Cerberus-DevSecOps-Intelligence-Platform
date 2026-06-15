<?php
// components/severity_badge.php — usage: severity_badge('critical')
function severity_badge(string $sev): string {
    $s = strtolower($sev);
    $valid = ['critical','high','medium','low','info'];
    if (!in_array($s, $valid, true)) $s = 'info';
    return '<span class="badge badge-' . $s . '">' . strtoupper($s) . '</span>';
}
function status_badge(string $status): string {
    $s = strtolower($status);
    $map = ['passed'=>'passed','failed'=>'failed','blocked'=>'blocked','running'=>'running','queued'=>'queued','pending'=>'pending','cancelled'=>'info','open'=>'high','confirmed'=>'medium','in_progress'=>'medium','fixed'=>'low','false_positive'=>'info','wont_fix'=>'info','warning'=>'high'];
    $cls = $map[$s] ?? 'info';
    $extra = $s === 'running' ? '<span class="pulse-dot"></span> ' : '';
    return '<span class="badge badge-' . $cls . '">' . $extra . strtoupper(str_replace('_',' ',$s)) . '</span>';
}
function role_badge(string $role): string {
    $r = strtolower($role);
    return '<span class="badge badge-role-' . $r . '">' . strtoupper(str_replace('_',' ',$r)) . '</span>';
}
function score_gauge(float $score, int $size = 120): string {
    return '<div class="score-gauge" data-score="' . htmlspecialchars((string)$score) . '" data-size="' . $size . '" style="width:' . $size . 'px;height:' . $size . 'px"></div>';
}
function pipeline_flow(array $stages): string {
    $h = '<div class="pipeline-flow">';
    foreach ($stages as $i => $s) {
        if ($i > 0) $h .= '<div class="stage-connector"></div>';
        $cls = strtolower($s['status'] ?? 'pending');
        $name = htmlspecialchars($s['name'] ?? $s['stage_name'] ?? 'stage', ENT_QUOTES);
        $h .= '<div class="stage-chip ' . $cls . '"><span class="dot"></span>' . $name . '</div>';
    }
    return $h . '</div>';
}
function empty_state(string $title, string $message, string $cta_label = '', string $cta_url = ''): string {
    $h = '<div class="empty">'
        . '<svg width="64" height="64" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>'
        . '<h4>' . htmlspecialchars($title) . '</h4>'
        . '<p>' . htmlspecialchars($message) . '</p>';
    if ($cta_label) $h .= '<a class="btn btn-primary mt-16" href="' . htmlspecialchars($cta_url) . '">' . htmlspecialchars($cta_label) . '</a>';
    return $h . '</div>';
}
function breadcrumb(array $crumbs): string {
    $parts = [];
    foreach ($crumbs as $c) {
        if (isset($c['url'])) $parts[] = '<a href="' . htmlspecialchars($c['url']) . '" style="color:var(--ink-muted)">' . htmlspecialchars($c['label']) . '</a>';
        else $parts[] = '<span>' . htmlspecialchars($c['label']) . '</span>';
    }
    return '<nav class="eyebrow" style="margin-bottom:12px">' . implode(' / ', $parts) . '</nav>';
}
