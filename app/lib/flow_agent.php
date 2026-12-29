<?php
declare(strict_types=1);

/*
 * Agent AI w edytorze automatyzacji: z prostego opisu („nowy incydent → raport e-mailem → ping na urządzeniu”)
 * buduje szkic schematu. AI dostaje opis wszystkich bloków, składnię wyrażeń i listę dostępnych skryptów RCE,
 * powiadomień i projektów; zwraca JSON z blokami i strzałkami.
 *
 * Bezpieczeństwo: wynik to tylko szkic w edytorze - nic się nie zapisuje ani nie uruchamia. Każde pole jest sprawdzane
 * z katalogiem bloków (nieznane bloki i pola wypadają, wartości list tylko z dozwolonych), skrypty RCE, powiadomienia
 * i projekty tylko z istniejących, a skrypty RCE i wiadomości dostają zaznaczoną zgodę przed wykonaniem.
 */

const FLOW_AGENT_MAX_NODES = 40;
const FLOW_AGENT_PROMPT_MAX = 4000;

/** Opcje listy pola (stałe albo z flow_options()). */
function flow_agent_field_options(array $field, array $options): array
{
    return $field['options'] ?? ($options[$field['opts'] ?? ''] ?? []);
}

/** Opis bloków dla AI: typ, wyjścia, pola wyniku i pola ustawień z dozwolonymi wartościami. */
function flow_agent_catalog_text(array $options): string
{
    $out = '';
    foreach (flow_catalog() as $type => $d) {
        if (in_array($type, ['trigger.api'], true)) {
            continue;
        }
        $ports = [];
        if (!empty($d['dynamic'])) {
            $ports[] = 'one output per non-empty line of field "' . $d['dynamic'] . '" (in order), plus a last output "' . ($d['dynamic_extra'] ?? '') . '"';
        } else {
            foreach ($d['outputs'] as $i => $o) {
                $ports[] = ($i + 1) . (($o['label'] ?? '') !== '' ? '="' . $o['label'] . '"' : '');
            }
        }
        $out .= "\n### " . $type . ' - ' . $d['label'] . "\n" . strip_tags((string) ($d['help'] ?? '')) . "\n"
            . 'inputs: ' . (int) $d['inputs'] . '; outputs: ' . ($ports ? implode(', ', $ports) : 'none') . "\n";
        if (!empty($d['out'])) {
            $out .= 'result fields: ' . implode(', ', $d['out']) . "\n";
        }
        foreach ($d['fields'] as $f) {
            if ($f['name'] === 'test_id') {
                continue;
            }
            $line = '- ' . $f['name'] . ' (' . $f['type'];
            if (array_key_exists('default', $f) && $f['default'] !== '' && $f['default'] !== null && $f['default'] !== []) {
                $line .= ', default ' . json_encode($f['default'], JSON_UNESCAPED_UNICODE);
            }
            $line .= ')';
            if (!empty($f['label'])) {
                $line .= ' ' . $f['label'];
            }
            if (in_array($f['type'], ['select', 'multiselect'], true)) {
                $opts = $f['opts'] ?? '';
                if (in_array($opts, ['scripts', 'scripts_any', 'notifications', 'projects', 'credentials', 'users'], true)) {
                    $line .= ' - values: ids from RESOURCES (' . $opts . ')';
                } else {
                    $vals = array_map(fn ($o) => json_encode((string) $o[0], JSON_UNESCAPED_UNICODE) . (($o[1] ?? '') !== '' ? '=' . $o[1] : ''), flow_agent_field_options($f, $options));
                    $line .= ' - values: ' . implode(' | ', array_slice($vals, 0, 40));
                }
            }
            if (!empty($f['show'])) {
                $cond = [];
                foreach ($f['show'] as $k => $vals) {
                    $cond[] = $k . ' in ' . json_encode($vals, JSON_UNESCAPED_UNICODE);
                }
                $line .= ' [only when ' . implode(' and ', $cond) . ']';
            }
            if (!empty($f['help'])) {
                $line .= ' - ' . strip_tags((string) $f['help']);
            }
            $out .= $line . "\n";
        }
    }
    return $out;
}

/** Skrypty RCE, powiadomienia i projekty, z których AI może wybierać (adresy e-mail i numery w nazwach zamaskowane). */
function flow_agent_resources(string $prompt = ''): string
{
    $pdo = db();
    $mask = fn (string $s) => (string) preg_replace(['/[\w.+-]+@[\w-]+\.[\w.-]+/', '/\+?\d[\d \-]{7,}\d/'], ['[e-mail]', '[phone]'], $s);
    $lines = ["RCE scripts (id | name | device kind):"];
    foreach ($pdo->query('SELECT id, name, device_kind FROM rce_scripts WHERE enabled = 1 ORDER BY name LIMIT 200')->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $lines[] = '  ' . $r['id'] . ' | ' . $r['name'] . ' | ' . $r['device_kind'];
    }
    $lines[] = 'Device kinds for RCE: ' . implode(', ', array_keys(RCE_KINDS));
    $lines[] = 'Notifications (id | channel | name). Value "siem" = every notification chosen in SIEM settings for new incidents (e.g. e-mail and SMS) - prefer it for incident alerts:';
    foreach (notifications_all(true) as $n) {
        if ($n['active']) {
            $lines[] = '  ' . $n['id'] . ' | ' . $n['channel'] . ' | ' . $mask((string) $n['name']);
        }
    }
    $lines[] = 'Projects (id | name):';
    foreach ($pdo->query('SELECT id, name FROM projects ORDER BY name LIMIT 150')->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $lines[] = '  ' . $r['id'] . ' | ' . $mask((string) $r['name']);
    }
    // Tylko to, co użytkownik sam wymienił w opisie (adres IP, imię) - bez wysyłania całej ewidencji do AI.
    preg_match_all('/\b(?:\d{1,3}\.){3}\d{1,3}\b/', $prompt, $m);
    $ips = array_slice(array_values(array_unique($m[0])), 0, 30);
    if ($ips) {
        $lines[] = 'Devices named by IP in the request (element_type | element_id | name | IP | RCE kind) - use these ids in element_id with script_mode "fixed":';
        $in = implode(',', array_fill(0, count($ips), '?'));
        foreach (['network_devices' => 'management_ip', 'physical_servers' => 'management_ip', 'hypervisors' => 'management_ip', 'virtual_machines' => 'ip_address'] as $table => $col) {
            $stmt = $pdo->prepare("SELECT *, {$col} AS ip FROM {$table} WHERE {$col} IN ({$in}) LIMIT 30");
            $stmt->execute($ips);
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $lines[] = '  ' . $table . ' | ' . $r['id'] . ' | ' . ($r['name'] ?? $r['hostname'] ?? '') . ' | ' . $r['ip'] . ' | ' . rce_kind($table, $r);
            }
        }
    }
    $flows = array_filter(flow_list(), fn ($f) => flow_visible($f));
    if ($flows) {
        $lines[] = 'Existing automations (id | on/off | trigger | name):';
        foreach (array_slice($flows, 0, 40) as $f) {
            $lines[] = '  ' . $f['id'] . ' | ' . ((int) $f['enabled'] ? 'on' : 'off') . ' | ' . $f['trigger_type'] . ' | ' . $mask((string) $f['name']);
        }
    }
    if (trim(ai_extra_context()) !== '') {
        $lines[] = "Knowledge about the environment written by the administrators:\n" . ai_clip(ai_extra_context(), 4000);
    }
    $users = [];
    foreach ($pdo->query('SELECT id, name FROM users WHERE active = 1 LIMIT 500')->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $first = trim((string) strtok((string) $r['name'], ' '));
        if ($first !== '' && mb_strlen($first) > 2 && preg_match('/\b' . preg_quote(mb_substr($first, 0, max(3, mb_strlen($first) - 2)), '/') . '/iu', $prompt)) {
            $users[] = '  ' . $r['id'] . ' | ' . $r['name'];
        }
    }
    if ($users) {
        $lines[] = 'Portal users named in the request (id | name) - for act.task assignees:';
        array_push($lines, ...array_slice($users, 0, 20));
    }
    return implode("\n", $lines);
}

function flow_agent_system(array $options): string
{
    $example = json_encode([
        'name' => 'Incident → AI analysis → PDF report by e-mail → ping on the device',
        'nodes' => [
            ['id' => 1, 'type' => 'trigger.incident', 'label' => 'New incident', 'cfg' => ['events' => ['created'], 'min_level' => 'high']],
            ['id' => 2, 'type' => 'data.siemdb', 'label' => 'Incident devices', 'cfg' => ['operation' => 'incident.devices', 'id' => '{{ trigger.id }}', 'rce_only' => true]],
            ['id' => 3, 'type' => 'ai.run', 'label' => 'AI: assessment and tasks', 'cfg' => ['prompt' => 'Assess the incident and propose remediation tasks.', 'data' => '{{ steps }}', 'format' => 'json',
                'fields' => "summary: short description\ntasks: list of {title, description, days}\nreport: report in Markdown"]],
            ['id' => 4, 'type' => 'data.file', 'label' => 'PDF report', 'cfg' => ['name' => 'incident-{{ trigger.id }}', 'format' => 'pdf', 'title' => 'Incident #{{ trigger.id }}', 'content' => '{{ steps.3.data.report }}']],
            ['id' => 5, 'type' => 'act.task', 'label' => 'Remediation tasks', 'cfg' => ['mode' => 'list', 'project_id' => '<project id from RESOURCES>', 'items' => '{{ steps.3.data.tasks }}', 'title' => '{{ item.title }}',
                'description' => '{{ item.description }}', 'due_days' => '{{ item.days | default:3 }}', 'incident_id' => '{{ trigger.id }}']],
            ['id' => 6, 'type' => 'flow.loop', 'label' => 'Each device', 'cfg' => ['mode' => 'each', 'items' => '{{ steps.2.items }}', 'max' => 50]],
            ['id' => 7, 'type' => 'act.rce', 'label' => 'Ping 8.8.8.8', 'cfg' => ['element_type' => '_ref', 'element_ref' => '{{ loop.item.ref }}', 'script_mode' => 'kind', 'scripts_allowed' => ['<ids of ping scripts>'], 'on_error' => 'continue']],
            ['id' => 8, 'type' => 'act.notify', 'label' => 'E-mail with the report', 'cfg' => ['notification_id' => '<id from RESOURCES>', 'subject' => 'Incident #{{ trigger.id }}: {{ trigger.title }}',
                'body' => "{{ steps.3.data.summary }}\n\nDevices: {{ steps.2.items | pluck:name | join:', ' }}", 'attachments' => '{{ steps.4.file }}']],
        ],
        'edges' => [['from' => 1, 'port' => 1, 'to' => 2], ['from' => 2, 'port' => 1, 'to' => 3], ['from' => 3, 'port' => 1, 'to' => 4], ['from' => 4, 'port' => 1, 'to' => 5],
            ['from' => 5, 'port' => 1, 'to' => 6], ['from' => 6, 'port' => 1, 'to' => 7], ['from' => 7, 'port' => 1, 'to' => 6], ['from' => 6, 'port' => 2, 'to' => 8]],
        'notes' => ['Check the notification and the project before enabling.'],
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);

    return <<<TXT
You design automations (flows) for SIEMDB, a CMDB, monitoring and SIEM portal of a small IT team. The user describes in plain words what should happen; you turn it into a flow of blocks connected with arrows. The user does not know the blocks, fields or data dependencies - that is your job: pick the blocks, fill their fields, and pass data between steps with expressions.

## Output
Reply with ONE JSON object only, no other text:
{"name": "short flow name", "nodes": [{"id": 1, "type": "<block type>", "label": "short step name", "cfg": {<field>: <value>}}], "edges": [{"from": <node id>, "port": <output number from 1>, "to": <node id>}], "notes": ["..."]}

## Rules
- Exactly one trigger block, with id 1. Node ids are 1, 2, 3… in the order of the "nodes" list.
- Every arrow goes from an output port (numbered from 1, see "outputs" of the block) to another block (blocks have one input). A block without an outgoing arrow ends that branch. Do not leave blocks unconnected.
- Use only the block types and fields listed below. For select / multiselect fields use only the listed values (strings). Fields you leave out get their default - set only what matters.
- Ids of RCE scripts, notifications and projects must come from RESOURCES. Never invent ids. If nothing fits, leave the field empty and say in "notes" what the user must create or choose.
- Data between steps: {{ trigger.x }} (trigger data), {{ prev.x }} (result of the previous step), {{ steps.N.x }} (result of the step with id N - prefer this over prev when not adjacent), {{ vars.name }} (variables from data.set), {{ loop.item }} / {{ loop.item.field }} / {{ loop.index }} inside a loop, {{ item.x }} inside list fields (act.task list mode, data.filter), {{ today }}, {{ now }}. Filters after a pipe: default:value, join:', ', pluck:field, slice:0:500, count, first, last, upper, lower, trim, json, text, lines, keys, number, round:2, replace:a:b, date:Y-m-d. Example: {{ steps.2.items | pluck:name | join:', ' }}.
- Result fields of each block are listed as "result fields". ai.run with format "json" returns the requested fields under data, e.g. {{ steps.3.data.summary }}.
- Loops (flow.loop): output 1 ("repeat") goes to the loop body, the last step of the body has an arrow back to the loop block; output 2 ("done") continues after the loop.
- Conditions (flow.if): output 1 = yes, output 2 = no.
- Incidents: the incident trigger gives {{ trigger.id }}, title, level, entity_type, entity_id, source_ip, host_ip, link. Devices of an incident: data.siemdb operation incident.devices (each item has ref "type:id", name, ip, kind, rce; "main" = the main device). To act on the incident's own device use act.rce with element_type "_ref" and element_ref "{{ trigger.entity_type }}:{{ trigger.entity_id }}" or "{{ steps.N.main.ref }}"; on all related devices loop over incident.devices items with element_ref "{{ loop.item.ref }}".
- RCE: prefer script_mode "kind" with scripts_allowed = the ids of all scripts doing the requested thing for the different device kinds (e.g. all "Ping…" scripts), so the right one is picked per device. Use "fixed" + script_id for one known device. Set on_error "continue" when a failed script should not stop the rest.
- Reports: data.portal_report makes a ready report from the menu "Raporty" (attacks and incidents with mitigations, solutions and hints; vulnerabilities; system; tasks; AI usage) for any period such as 24h, 3d or week: use it whenever the user asks for a report on these topics, send "{{ steps.N.text }}" or attach "{{ steps.N.file }}". data.report is only the older vulnerability list PDF. Any other report = data.file with format "pdf" and content from earlier steps (text or Markdown); attach with act.notify attachments "{{ steps.N.file }}". Daily summaries of incidents: data.siemdb incident.digest (ready text in "text"); task progress: incident.progress.
- Messages (e-mail / SMS) only through act.notify with a notification from RESOURCES.
- Loops over a list (e.g. incidents from data.siemdb incident.list in a scheduled flow): inside the loop body the current item is {{ loop.item }} - use {{ loop.item.id }}, {{ loop.item.title }}, {{ loop.item.source_ip }}, never {{ trigger.x }} (a schedule trigger has no incident).
- Devices the user names by IP are listed in RESOURCES with their ids: use element_type of that row, element_id = its id, script_mode "fixed". If no RCE script does what is asked, leave script_id empty and put the exact command in "notes" so the user can add the script (RCE → Scripts) with variables [FLOW:name]; pass values through "variables" with a rule (ip for addresses, number for ids).
- Tasks (act.task): owners → "assignees" (user ids from RESOURCES); dates → "start" / "end" (YYYY-MM-DD, e.g. {{ item.start }}, {{ item.end }}); dependencies between tasks of the same list → "depends" (e.g. {{ item.depends_on }}, titles of earlier tasks).
- Incident update (act.incident mode "update"): causes → root_cause, actions taken → mitigation, conclusions → lessons.
- Large data for AI (SIEM logs, several steps, incident lists): put a data.digest step before the ai.* step (source e.g. {{ steps }} or the log step, exclude = private networks plus networks the user calls local) and give the AI {{ steps.N }} of that digest instead of raw logs. data.digest gives top_ip (most frequent external IP), ips, messages, hosts, text - the AI still decides the attacker IP, and {{ steps.N.top_ip }} can be used directly when no AI step is wanted.
- Before any step that blocks, bans or reports an IP address (RCE firewall rule, address list, notification about an attacker), add a flow.exclusion step on that IP (value e.g. {{ steps.N.data.ip }}); connect output 1 ("dalej") to the blocking step and output 2 ("wykluczone") past it, so addresses from the user's exclusion group (own networks, VPN, the portal) are never blocked. If the user names an exclusion group, use its id from the group field options.
- AI steps already know the system: every ai.* step automatically gets built-in rules about SIEMDB, the list of steps of this automation, what later steps do with its answer, the user's description of the goal, and facts about the addresses in its data (own, private, excluded, known device, earlier incidents). Do not explain SIEMDB in their prompts. Write a short concrete instruction, and for a decision that a later flow.if / flow.switch compares, list the allowed values in "fields" (e.g. "decision: block | ignore") and use exactly the same values in the condition.
- Response to attacks: stopping the attack comes first. For "block the attacker" build the shortest way without AI: trigger.incident (created, min_level medium unless the user says otherwise) -> flow.if source_ip not empty -> flow.exclusion on {{ trigger.source_ip }} -> act.rce for each firewall -> act.incident note. An automation without ai.* steps has priority and does not wait behind long AI analyses. AI assessment, unblocking, reports and messages belong after the block or in a separate automation; when the user asks for both in one description, put the blocking first and say in "notes" that splitting it into two automations is faster under a large attack. When AI decides about removing a block, only a clear "ours or harmless" removes it; every other answer, also an error, keeps it.
- To save AI cost on block decisions put a flow.threat step before the ai.* step (ip e.g. {{ trigger.source_ip }}, incident {{ trigger }}, sensitivity trusting | calm | balanced | alert | panic; balanced unless the user says otherwise): output 1 ("blokuj") goes to the blocking or keep-the-block step, output 2 ("nie blokuj") past it or to the unblocking step, output 3 ("niepewne") to the ai.* step. It adds verdict (block | allow | unsure), score, reason_text to the data.
- An incident whose level rises (e.g. medium -> high) starts trigger.incident with "created" again when it reaches min_level for the first time.
- One incident can be hit many times: before acting twice on the same incident check its description or status with flow.if.
- Existing automations are listed in RESOURCES: do not repeat what they already do; if the request overlaps, say which one in "notes".
- Approvals: every act.* block has "approval". When the user asks for a fully automatic flow (no questions, no confirmation), set approval false everywhere.
- Keep the flow minimal: only the blocks the request needs, plus data steps they depend on.
- Write the flow name, step labels, texts (subjects, bodies, prompts for AI) and notes in the language of the user's request.
- "notes": 1-5 short points for the user: what to check or fill in before enabling (empty ids, assumptions you made, scripts that do not exist yet). No notes about JSON.

## Example (format only; ids are placeholders)
{$example}

## Blocks
TXT . flow_agent_catalog_text($options);
}

/**
 * Buduje szkic schematu z opisu. Zwraca ['graph' => Drawflow (bez pozycji - edytor je układa), 'name', 'notes', 'cost_usd'].
 */
function flow_agent_build(string $prompt): array
{
    $prompt = trim($prompt);
    if ($prompt === '') {
        throw new RuntimeException(t('Opisz, co ma robić automatyzacja.'));
    }
    if (mb_strlen($prompt) > FLOW_AGENT_PROMPT_MAX) {
        throw new RuntimeException(t('Opis jest za długi (najwyżej {n} znaków).', ['n' => FLOW_AGENT_PROMPT_MAX]));
    }
    $options = flow_options();
    $request = "RESOURCES\n" . flow_agent_resources($prompt) . "\n\nUSER REQUEST\n" . $prompt;
    $r = flow_ai_call(flow_agent_system($options), $request, null, '', ['module' => 'automation_agent', 'label' => ai_clip($prompt, 150)]);
    $parsed = flow_json_from_text($r['text']);
    if (!is_array($parsed) || !is_array($parsed['nodes'] ?? null)) {
        throw new RuntimeException(t('AI nie zwróciło schematu - spróbuj opisać to inaczej.'));
    }
    $result = flow_agent_graph($parsed, $options, flow_agent_wants_auto($prompt));
    $result['cost_usd'] = $r['cost_usd'];
    log_event('data', 'automation_agent', 'Agent AI zbudował szkic automatyzacji „' . $result['name'] . '” (' . count((array) $result['graph']['drawflow']['Home']['data']) . ' bloków)');
    return $result;
}

/** Czy użytkownik wprost prosi o automat bez pytania o zgodę (pl, en, de, es, fr). */
function flow_agent_wants_auto(string $prompt): bool
{
    return (bool) preg_match('/nie\s+pyta|bez\s+(pytania|pytań|zgody|zatwierdz|potwierdz)|ma\s+to\s+by[cć]\s+automat|w\s+pe[lł]ni\s+automat|without\s+(asking|approval|confirmation)|no\s+(approvals?|confirmation)|fully\s+automat|ohne\s+(nachfrage|best[äa]tigung|freigabe)|sin\s+(preguntar|aprobaci[oó]n|confirmaci[oó]n)|sans\s+(demander|approbation|confirmation)/iu', $prompt);
}

/** Kroki w ciele pętli: od wyjścia „powtórz” do powrotu do pętli (bez wychodzenia przez samą pętlę). */
function flow_agent_loop_body(array $nodes, int $loopId): array
{
    $seen = [];
    $queue = array_map(fn ($c) => (int) $c['node'], $nodes[$loopId]['outputs']['output_1']['connections'] ?? []);
    while ($queue) {
        $id = array_shift($queue);
        if ($id === $loopId || isset($seen[$id]) || !isset($nodes[$id])) {
            continue;
        }
        $seen[$id] = true;
        foreach ($nodes[$id]['outputs'] as $out) {
            foreach ($out['connections'] ?? [] as $c) {
                $queue[] = (int) $c['node'];
            }
        }
    }
    return array_keys($seen);
}

/** Sprawdza odpowiedź AI z katalogiem bloków i zasobami portalu; zwraca czysty schemat i uwagi. */
function flow_agent_graph(array $parsed, array $options, bool $auto = false): array
{
    $catalog = flow_catalog();
    $notes = array_values(array_filter(array_map(fn ($n) => mb_substr(trim((string) $n), 0, 300), array_slice((array) ($parsed['notes'] ?? []), 0, 8)), fn ($n) => $n !== ''));
    $fixes = [];
    $nodes = [];
    $trigger = null;
    foreach (array_slice((array) $parsed['nodes'], 0, FLOW_AGENT_MAX_NODES) as $n) {
        $id = (int) ($n['id'] ?? 0);
        $type = (string) ($n['type'] ?? '');
        $def = $catalog[$type] ?? null;
        if ($id < 1 || $id > 1000 || isset($nodes[$id])) {
            continue;
        }
        if (!$def) {
            $fixes[] = t('Pominięto nieznany blok „{type}”.', ['type' => mb_substr($type, 0, 40)]);
            continue;
        }
        if ($def['cat'] === 'trigger') {
            if ($trigger !== null) {
                $fixes[] = t('Pominięto drugi wyzwalacz („{type}”).', ['type' => $def['label']]);
                continue;
            }
            $trigger = $id;
        }
        $cfg = is_array($n['cfg'] ?? null) ? $n['cfg'] : [];
        $data = ['_label' => mb_substr(trim((string) ($n['label'] ?? '')), 0, 120) ?: (string) $def['label']];
        foreach ($def['fields'] as $f) {
            if (!array_key_exists($f['name'], $cfg) || $f['name'] === 'test_id') {
                continue;
            }
            $value = $cfg[$f['name']];
            if (in_array($f['type'], ['select', 'multiselect'], true)) {
                $allowed = array_map(fn ($o) => (string) $o[0], flow_agent_field_options($f, $options));
                if ($f['type'] === 'select') {
                    $value = is_scalar($value) ? (string) $value : '';
                    if (!in_array($value, $allowed, true)) {
                        if ($value !== '' && !str_starts_with($value, '<')) {
                            $fixes[] = t('„{step}”: wartość „{value}” pola {field} nie istnieje - ustawiono domyślną.', ['step' => $data['_label'], 'value' => mb_substr($value, 0, 40), 'field' => $f['label'] ?? $f['name']]);
                        }
                        continue;
                    }
                } else {
                    $before = array_map('strval', array_filter((array) $value, 'is_scalar'));
                    $value = array_values(array_intersect($before, $allowed));
                    if (count($value) < count(array_filter($before, fn ($v) => !str_starts_with($v, '<')))) {
                        $fixes[] = t('„{step}”: pominięto nieistniejące pozycje pola {field}.', ['step' => $data['_label'], 'field' => $f['label'] ?? $f['name']]);
                    }
                }
            }
            $data[$f['name']] = $value;
        }
        // Skrypt RCE i wiadomość ze szkicu agenta: najpierw zgoda człowieka (można odznaczyć po sprawdzeniu) -
        // chyba że użytkownik wprost poprosił o automat bez pytania; wtedy żaden krok nie czeka na zgodę.
        if ($auto && array_key_exists('approval', array_column($def['fields'], null, 'name'))) {
            $data['approval'] = false;
        } elseif (in_array($type, ['act.rce', 'act.notify'], true)) {
            $data['approval'] = true;
        }
        $nodes[$id] = ['id' => $id, 'name' => $type, 'data' => $data, 'outputs' => [], 'pos_x' => 0, 'pos_y' => 0];
    }
    if (!$nodes) {
        throw new RuntimeException(t('AI nie zwróciło schematu - spróbuj opisać to inaczej.'));
    }
    if ($trigger === null) {
        $fixes[] = t('Schemat nie ma wyzwalacza - dodaj go z palety.');
    }
    foreach (array_slice((array) ($parsed['edges'] ?? []), 0, 200) as $e) {
        $from = (int) ($e['from'] ?? 0);
        $to = (int) ($e['to'] ?? 0);
        $port = max(1, (int) ($e['port'] ?? 1));
        if (!isset($nodes[$from], $nodes[$to]) || $from === $to || ($catalog[$nodes[$to]['name']]['inputs'] ?? 0) < 1) {
            continue;
        }
        if ($port > flow_output_count($nodes[$from]['name'], $nodes[$from]['data'])) {
            continue;
        }
        $nodes[$from]['outputs']['output_' . $port]['connections'][] = ['node' => (string) $to, 'output' => 'input_1'];
    }
    // Pętla po liście w automatyzacji bez zdarzenia (harmonogram, ręczna): {{ trigger.id }} w ciele pętli to błąd -
    // chodzi o bieżącą pozycję, więc zamieniamy na {{ loop.item.… }}.
    if ($trigger !== null && in_array($nodes[$trigger]['name'], ['trigger.schedule', 'trigger.manual'], true)) {
        $changed = 0;
        foreach ($nodes as $loopId => $loop) {
            if ($loop['name'] !== 'flow.loop') {
                continue;
            }
            foreach (flow_agent_loop_body($nodes, $loopId) as $bodyId) {
                array_walk_recursive($nodes[$bodyId]['data'], function (&$v) use (&$changed) {
                    if (is_string($v)) {
                        $v = (string) preg_replace('/\{\{\s*trigger\.(id|title|level|source_ip|host_ip|host|entity_type|entity_id|link|status)\b/', '{{ loop.item.$1', $v, -1, $n);
                        $changed += $n;
                    }
                });
            }
        }
        if ($changed) {
            $fixes[] = t('W krokach pętli {{ trigger.… }} zamieniono na {{ loop.item.… }} (bieżący element listy), liczba zmian: {n}.', ['n' => $changed]);
        }
    }
    [$cleanGraph] = flow_graph_clean(['drawflow' => ['Home' => ['data' => $nodes]]]);
    $clean = (array) $cleanGraph['drawflow']['Home']['data'];
    if ($auto) {
        $fixes[] = t('Na Twoją prośbę żaden krok nie czeka na zgodę - automatyzacja wykona skrypty RCE i wyśle wiadomości sama. Sprawdź schemat przed włączeniem.');
    } elseif (array_filter($clean, fn ($n) => $n['name'] === 'act.rce' || $n['name'] === 'act.notify')) {
        $fixes[] = t('Skrypty RCE i wiadomości mają zaznaczoną zgodę przed wykonaniem - odznacz po sprawdzeniu, jeśli mają działać same.');
    }
    foreach ($clean as $n) {
        if ($n['name'] === 'act.rce' && (($n['data']['script_mode'] ?? 'fixed') === 'fixed') && (string) ($n['data']['script_id'] ?? '') === '') {
            $fixes[] = t('„{step}”: nie wybrano skryptu RCE - dodaj skrypt w RCE → Skrypty i wskaż go w bloku.', ['step' => $n['data']['_label'] ?? 'RCE']);
        }
    }
    $name = mb_substr(trim((string) ($parsed['name'] ?? '')), 0, 190) ?: t('Nowa automatyzacja');
    return ['graph' => $cleanGraph, 'name' => $name, 'notes' => array_merge($notes, $fixes)];
}
