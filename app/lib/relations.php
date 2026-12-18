<?php

/**
 * Powiązania wspólne dla wszystkich elementów: własna nazwa (alias), projekty, osoby kontaktowe,
 * licencje, zdjęcia/załączniki oraz dane dostępu do zarządzania (URL, login, hasło szyfrowane).
 */

function migrate_relations(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';

    $pdo->exec("CREATE TABLE IF NOT EXISTS entity_aliases (
        id INT AUTO_INCREMENT PRIMARY KEY,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        alias VARCHAR(190) NOT NULL,
        updated_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        UNIQUE KEY uq_entity_alias (entity_type, entity_id)
    ) {$charset}");

    $pdo->exec("CREATE TABLE IF NOT EXISTS projects (
        id INT AUTO_INCREMENT PRIMARY KEY,
        company_id INT NULL,
        name VARCHAR(190) NOT NULL,
        code VARCHAR(60) NULL,
        status ENUM('planned', 'active', 'on_hold', 'closed') NOT NULL DEFAULT 'active',
        owner VARCHAR(190) NULL,
        start_date DATE NULL,
        end_date DATE NULL,
        description TEXT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) {$charset}");

    $pdo->exec("CREATE TABLE IF NOT EXISTS project_links (
        id INT AUTO_INCREMENT PRIMARY KEY,
        project_id INT NOT NULL,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        notes VARCHAR(255) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_project_links (project_id, entity_type, entity_id),
        INDEX idx_project_links_entity (entity_type, entity_id)
    ) {$charset}");

    $pdo->exec("CREATE TABLE IF NOT EXISTS contacts (
        id INT AUTO_INCREMENT PRIMARY KEY,
        company_id INT NULL,
        name VARCHAR(190) NOT NULL,
        position VARCHAR(190) NULL,
        email VARCHAR(190) NULL,
        phone VARCHAR(80) NULL,
        phone2 VARCHAR(80) NULL,
        notes TEXT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) {$charset}");

    $pdo->exec("CREATE TABLE IF NOT EXISTS contact_links (
        id INT AUTO_INCREMENT PRIMARY KEY,
        contact_id INT NOT NULL,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        role VARCHAR(120) NULL,
        notes VARCHAR(255) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_contact_links (contact_id, entity_type, entity_id, role),
        INDEX idx_contact_links_entity (entity_type, entity_id)
    ) {$charset}");

    $pdo->exec("CREATE TABLE IF NOT EXISTS licenses (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(190) NOT NULL,
        vendor VARCHAR(190) NULL,
        product VARCHAR(190) NULL,
        license_type VARCHAR(120) NULL,
        license_key TEXT NULL,
        seats INT NULL,
        valid_from DATE NULL,
        valid_to DATE NULL,
        support_until DATE NULL,
        support_email VARCHAR(190) NULL,
        support_phone VARCHAR(80) NULL,
        cost VARCHAR(80) NULL,
        notes TEXT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) {$charset}");

    $pdo->exec("CREATE TABLE IF NOT EXISTS license_links (
        id INT AUTO_INCREMENT PRIMARY KEY,
        license_id INT NOT NULL,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        notes VARCHAR(255) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_license_links (license_id, entity_type, entity_id),
        INDEX idx_license_links_entity (entity_type, entity_id)
    ) {$charset}");

    $pdo->exec("CREATE TABLE IF NOT EXISTS attachments (
        id INT AUTO_INCREMENT PRIMARY KEY,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        file_name VARCHAR(190) NOT NULL,
        stored_name VARCHAR(120) NOT NULL,
        mime VARCHAR(80) NOT NULL,
        size_bytes INT NOT NULL DEFAULT 0,
        caption VARCHAR(255) NULL,
        focus_y TINYINT UNSIGNED NOT NULL DEFAULT 50,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_attachments_entity (entity_type, entity_id)
    ) {$charset}");

    $alters = [
        // Dane zarządzania (iDRAC/iLO/CIMC, panel WWW, SSH)
        "ALTER TABLE physical_servers ADD COLUMN mgmt_url VARCHAR(255) NULL AFTER management_ip",
        "ALTER TABLE physical_servers ADD COLUMN mgmt_protocol VARCHAR(40) NULL AFTER mgmt_url",
        "ALTER TABLE physical_servers ADD COLUMN mgmt_login VARCHAR(190) NULL AFTER mgmt_protocol",
        "ALTER TABLE physical_servers ADD COLUMN mgmt_secret_enc TEXT NULL AFTER mgmt_login",
        "ALTER TABLE hypervisors ADD COLUMN mgmt_url VARCHAR(255) NULL AFTER management_ip",
        "ALTER TABLE hypervisors ADD COLUMN mgmt_protocol VARCHAR(40) NULL AFTER mgmt_url",
        "ALTER TABLE hypervisors ADD COLUMN mgmt_login VARCHAR(190) NULL AFTER mgmt_protocol",
        "ALTER TABLE hypervisors ADD COLUMN mgmt_secret_enc TEXT NULL AFTER mgmt_login",
        "ALTER TABLE network_devices ADD COLUMN mgmt_url VARCHAR(255) NULL AFTER management_ip",
        "ALTER TABLE network_devices ADD COLUMN mgmt_protocol VARCHAR(40) NULL AFTER mgmt_url",
        "ALTER TABLE network_devices ADD COLUMN mgmt_login VARCHAR(190) NULL AFTER mgmt_protocol",
        "ALTER TABLE network_devices ADD COLUMN mgmt_secret_enc TEXT NULL AFTER mgmt_login",
        // Pozycja w szafie (liczbowo, do rysunku szafy)
        "ALTER TABLE physical_servers ADD COLUMN rack_u_start INT NULL AFTER rack_unit",
        "ALTER TABLE physical_servers ADD COLUMN rack_u_height INT NULL AFTER rack_u_start",
        "ALTER TABLE network_devices ADD COLUMN rack_u_start INT NULL AFTER rack_unit",
        "ALTER TABLE network_devices ADD COLUMN rack_u_height INT NULL AFTER rack_u_start",
        // Firmy i serwerownie: adres, kontakt, położenie
        "ALTER TABLE companies ADD COLUMN address VARCHAR(255) NULL AFTER tax_id",
        "ALTER TABLE companies ADD COLUMN postal_code VARCHAR(20) NULL AFTER address",
        "ALTER TABLE companies ADD COLUMN city VARCHAR(120) NULL AFTER postal_code",
        "ALTER TABLE companies ADD COLUMN country VARCHAR(80) NULL AFTER city",
        "ALTER TABLE companies ADD COLUMN website VARCHAR(190) NULL AFTER phone",
        "ALTER TABLE data_centers ADD COLUMN postal_code VARCHAR(20) NULL AFTER address",
        "ALTER TABLE data_centers ADD COLUMN country VARCHAR(80) NULL AFTER postal_code",
        "ALTER TABLE data_centers ADD COLUMN contact_email VARCHAR(190) NULL AFTER country",
        "ALTER TABLE data_centers ADD COLUMN contact_phone VARCHAR(80) NULL AFTER contact_email",
        "ALTER TABLE data_centers ADD COLUMN access_info TEXT NULL AFTER contact_phone",
        "ALTER TABLE data_centers ADD COLUMN latitude DECIMAL(9,6) NULL AFTER access_info",
        "ALTER TABLE data_centers ADD COLUMN longitude DECIMAL(9,6) NULL AFTER latitude",
        // Systemy: wsparcie; połączenia: tryb i lista VLANów
        "ALTER TABLE business_systems ADD COLUMN support_email VARCHAR(190) NULL AFTER owner",
        "ALTER TABLE business_systems ADD COLUMN support_phone VARCHAR(80) NULL AFTER support_email",
        "ALTER TABLE business_systems ADD COLUMN url VARCHAR(255) NULL AFTER support_phone",
        "ALTER TABLE business_system_users ADD COLUMN application_id INT NULL AFTER business_system_id",
        "ALTER TABLE network_links ADD COLUMN link_mode ENUM('access', 'trunk', 'routed', 'other') NOT NULL DEFAULT 'access' AFTER vlan_id",
        "ALTER TABLE network_links ADD COLUMN vlan_tags VARCHAR(255) NULL AFTER link_mode",
        "ALTER TABLE network_links ADD COLUMN native_vlan INT NULL AFTER vlan_tags",
        "ALTER TABLE network_links ADD COLUMN cable_type VARCHAR(80) NULL AFTER native_vlan",
    ];
    foreach ($alters as $sql) {
        try {
            $pdo->exec($sql);
        } catch (Throwable $e) {
            // Kolumna już istnieje.
        }
    }
}
