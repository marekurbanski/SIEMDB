<?php

/**
 * Tagi: słownik (menu Słowniki) + przypisania do dowolnego elementu. Tagi służą też do nadawania uprawnień.
 *
 * Tabele (stały kontrakt):
 *  tags(id, name, color, description)
 *  entity_tags(id, tag_id, entity_type, entity_id)
 */

function migrate_tags(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS tags (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(80) NOT NULL,
        color VARCHAR(20) NOT NULL DEFAULT 'secondary',
        description VARCHAR(255) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_tags_name (name)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS entity_tags (
        id INT AUTO_INCREMENT PRIMARY KEY,
        tag_id INT NOT NULL,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_entity_tags (tag_id, entity_type, entity_id),
        INDEX idx_entity_tags_entity (entity_type, entity_id)
    ) {$charset}");
}

function tag_colors(): array
{
    return ['secondary' => t('Szary'), 'primary' => t('Niebieski'), 'info' => t('Turkusowy'), 'success' => t('Zielony'), 'warning' => t('Żółty'), 'danger' => t('Czerwony'), 'dark' => t('Ciemny')];
}

function tags_all(bool $refresh = false): array
{
    static $cache = null;
    if ($cache === null || $refresh) {
        $cache = [];
        foreach (db()->query('SELECT * FROM tags ORDER BY name') as $row) {
            $cache[(int) $row['id']] = $row;
        }
    }
    return $cache;
}

function tag_badge(array $tag, string $extraClass = ''): string
{
    $color = isset(tag_colors()[$tag['color'] ?? '']) ? $tag['color'] : 'secondary';
    return '<a class="badge badge-' . e($color) . ' font-weight-normal ' . e($extraClass) . '" href="index.php?page=entity&type=tags&action=edit&id=' . (int) $tag['id'] . '" title="' . e((string) ($tag['description'] ?? '')) . '"><i class="fas fa-tag mr-1"></i>' . e($tag['name']) . '</a>';
}

/** Tagi elementów danego typu: [entity_id => [tag_id, ...]] */
function entity_tags_map(string $type): array
{
    $stmt = db()->prepare('SELECT entity_id, tag_id FROM entity_tags WHERE entity_type = ?');
    $stmt->execute([$type]);
    $map = [];
    foreach ($stmt as $row) {
        $map[(int) $row['entity_id']][] = (int) $row['tag_id'];
    }
    return $map;
}

function entity_tag_ids(string $type, int $id): array
{
    $stmt = db()->prepare('SELECT tag_id FROM entity_tags WHERE entity_type = ? AND entity_id = ?');
    $stmt->execute([$type, $id]);
    return array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN));
}

/** Tagi, które bieżący użytkownik może przypinać: wszystkie, a ograniczony - tylko te, na które ma nadaną edycję. */
function tags_assignable(): array
{
    $tags = tags_all();
    if (!user_is_restricted()) {
        return $tags;
    }
    $allowed = [];
    foreach (user_grants((int) current_user_record()['id']) as $grant) {
        if ($grant['scope_type'] === 'tag' && !empty($grant['can_edit'])) {
            $allowed[(int) $grant['scope_id']] = true;
        }
    }
    return array_intersect_key($tags, $allowed);
}

function tag_assign(string $type, int $id, int $tagId): void
{
    if (isset(tags_assignable()[$tagId])) {
        db()->prepare('INSERT IGNORE INTO entity_tags (tag_id, entity_type, entity_id) VALUES (?, ?, ?)')->execute([$tagId, $type, $id]);
    }
}

function tag_unassign(string $type, int $id, int $tagId): void
{
    if (isset(tags_assignable()[$tagId])) {
        db()->prepare('DELETE FROM entity_tags WHERE tag_id = ? AND entity_type = ? AND entity_id = ?')->execute([$tagId, $type, $id]);
    }
}

function render_tags_editor(string $type, int $id, bool $canEdit): string
{
    if (!isset(sysmon_all_types()[$type]) || $type === 'tags') {
        return '';
    }
    $all = tags_all();
    $assigned = entity_tag_ids($type, $id);
    $assignable = $canEdit ? tags_assignable() : [];
    ob_start();
    ?>
    <div class="tags-editor mb-3" id="entity-tags">
        <span class="text-muted small mr-2"><i class="fas fa-tags mr-1"></i><?= te('Tagi:') ?></span>
        <?php foreach ($assigned as $tagId): ?>
            <?php if (!isset($all[$tagId])) { continue; } ?>
            <span class="tag-chip"><?= tag_badge($all[$tagId]) ?><?php if (isset($assignable[$tagId])): ?><a class="tag-remove" href="index.php?page=entity&type=<?= e($type) ?>&action=tag_remove&id=<?= (int) $id ?>&tag_id=<?= (int) $tagId ?>" title="<?= te('Usuń tag z elementu') ?>">&times;</a><?php endif; ?></span>
        <?php endforeach; ?>
        <?php if (!$assigned): ?><span class="text-muted small mr-2"><?= te('brak') ?></span><?php endif; ?>
        <?php $free = array_diff_key($assignable, array_flip($assigned)); ?>
        <?php if ($free): ?>
            <form method="post" action="index.php?page=entity&type=<?= e($type) ?>&action=tag_add&id=<?= (int) $id ?>" class="d-inline-flex align-items-center ml-1">
                <select class="form-control form-control-sm" name="tag_id" required style="width: auto">
                    <option value=""><?= te('+ dodaj tag') ?></option>
                    <?php foreach ($free as $tag): ?><option value="<?= (int) $tag['id'] ?>"><?= e($tag['name']) ?></option><?php endforeach; ?>
                </select>
                <button class="btn btn-sm btn-default ml-1"><?= te('Dodaj') ?></button>
            </form>
        <?php endif; ?>
        <?php if ($canEdit && !$all): ?><a class="small ml-2" href="index.php?page=entity&type=tags&action=new"><?= te('zdefiniuj pierwszy tag w Słownikach') ?></a><?php endif; ?>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Na stronie tagu: wszystkie elementy z tym tagiem. */
function render_tag_elements(int $tagId): string
{
    $stmt = db()->prepare('SELECT entity_type, entity_id FROM entity_tags WHERE tag_id = ? ORDER BY entity_type, entity_id');
    $stmt->execute([$tagId]);
    $rows = array_filter($stmt->fetchAll(), fn ($row) => user_can('view', $row['entity_type'], (int) $row['entity_id']));
    $types = sysmon_all_types();
    ob_start();
    ?>
    <div class="table-responsive">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="50">
            <thead><tr><th><?= te('Element') ?></th><th><?= te('Rodzaj') ?></th></tr></thead>
            <tbody>
            <?php foreach ($rows as $row): ?>
                <tr><td><?= entity_link($row['entity_type'], (int) $row['entity_id']) ?></td><td><?= e($types[$row['entity_type']][1] ?? $row['entity_type']) ?></td></tr>
            <?php endforeach; ?>
            <?php if (!$rows): ?><tr><td colspan="2" class="text-muted"><?= te('Żaden element nie ma jeszcze tego tagu. Tag przypina się na górze zakładki „Dane” dowolnego elementu.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
    <?php
    return (string) ob_get_clean();
}
