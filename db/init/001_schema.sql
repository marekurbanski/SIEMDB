SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci;

CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    email VARCHAR(190) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role ENUM('admin', 'editor', 'viewer') NOT NULL DEFAULT 'viewer',
    active TINYINT(1) NOT NULL DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE companies (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(190) NOT NULL,
    tax_id VARCHAR(60) NULL,
    contact_email VARCHAR(190) NULL,
    phone VARCHAR(80) NULL,
    notes TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE data_centers (
    id INT AUTO_INCREMENT PRIMARY KEY,
    company_id INT NOT NULL,
    name VARCHAR(190) NOT NULL,
    city VARCHAR(120) NULL,
    address VARCHAR(255) NULL,
    notes TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_data_centers_company FOREIGN KEY (company_id) REFERENCES companies(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE racks (
    id INT AUTO_INCREMENT PRIMARY KEY,
    data_center_id INT NOT NULL,
    name VARCHAR(190) NOT NULL,
    row_label VARCHAR(80) NULL,
    height_u INT NULL,
    notes TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_racks_data_center FOREIGN KEY (data_center_id) REFERENCES data_centers(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE vlans (
    id INT AUTO_INCREMENT PRIMARY KEY,
    vlan_tag INT NOT NULL,
    name VARCHAR(190) NOT NULL,
    subnet VARCHAR(80) NULL,
    gateway VARCHAR(80) NULL,
    notes TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_vlans_tag (vlan_tag)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE network_devices (
    id INT AUTO_INCREMENT PRIMARY KEY,
    rack_id INT NULL,
    name VARCHAR(190) NOT NULL,
    type ENUM('switch', 'router', 'firewall') NOT NULL DEFAULT 'switch',
    vendor VARCHAR(120) NULL,
    model VARCHAR(120) NULL,
    serial_number VARCHAR(120) NULL,
    rack_unit VARCHAR(40) NULL,
    management_ip VARCHAR(80) NULL,
    notes TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_network_devices_rack FOREIGN KEY (rack_id) REFERENCES racks(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE physical_servers (
    id INT AUTO_INCREMENT PRIMARY KEY,
    rack_id INT NULL,
    hostname VARCHAR(190) NOT NULL,
    vendor VARCHAR(120) NULL,
    model VARCHAR(120) NULL,
    serial_number VARCHAR(120) NULL,
    rack_unit VARCHAR(40) NULL,
    cpu VARCHAR(255) NULL,
    ram_gb INT NULL,
    storage TEXT NULL,
    lan TEXT NULL,
    management_ip VARCHAR(80) NULL,
    notes TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_physical_servers_rack FOREIGN KEY (rack_id) REFERENCES racks(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE hypervisors (
    id INT AUTO_INCREMENT PRIMARY KEY,
    physical_server_id INT NOT NULL,
    name VARCHAR(190) NOT NULL,
    type ENUM('esxi', 'proxmox', 'hyper-v', 'kvm', 'other') NOT NULL DEFAULT 'proxmox',
    version VARCHAR(120) NULL,
    management_ip VARCHAR(80) NULL,
    vlan_summary TEXT NULL,
    notes TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_hypervisors_physical_server FOREIGN KEY (physical_server_id) REFERENCES physical_servers(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE server_components (
    id INT AUTO_INCREMENT PRIMARY KEY,
    physical_server_id INT NOT NULL,
    component_type ENUM('cpu', 'ram', 'disk', 'nic', 'psu', 'raid', 'other') NOT NULL DEFAULT 'other',
    name VARCHAR(190) NOT NULL,
    capacity VARCHAR(120) NULL,
    serial_number VARCHAR(120) NULL,
    notes TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_server_components_physical_server FOREIGN KEY (physical_server_id) REFERENCES physical_servers(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE virtual_machines (
    id INT AUTO_INCREMENT PRIMARY KEY,
    hypervisor_id INT NOT NULL,
    vlan_id INT NULL,
    name VARCHAR(190) NOT NULL,
    os_type ENUM('linux', 'windows', 'bsd', 'other') NOT NULL DEFAULT 'linux',
    cpu_count INT NULL,
    ram_gb INT NULL,
    storage_gb INT NULL,
    ip_address VARCHAR(80) NULL,
    notes TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_virtual_machines_hypervisor FOREIGN KEY (hypervisor_id) REFERENCES hypervisors(id) ON DELETE CASCADE,
    CONSTRAINT fk_virtual_machines_vlan FOREIGN KEY (vlan_id) REFERENCES vlans(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE applications (
    id INT AUTO_INCREMENT PRIMARY KEY,
    virtual_machine_id INT NOT NULL,
    name VARCHAR(190) NOT NULL,
    type ENUM('apache', 'nginx', 'mysql', 'postgres', 'mssql', 'app', 'other') NOT NULL DEFAULT 'app',
    version VARCHAR(120) NULL,
    port INT NULL,
    config_path VARCHAR(255) NULL,
    notes TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_applications_vm FOREIGN KEY (virtual_machine_id) REFERENCES virtual_machines(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE business_systems (
    id INT AUTO_INCREMENT PRIMARY KEY,
    company_id INT NOT NULL,
    name VARCHAR(190) NOT NULL,
    owner VARCHAR(190) NULL,
    criticality ENUM('low', 'medium', 'high', 'critical') NOT NULL DEFAULT 'medium',
    description TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_business_systems_company FOREIGN KEY (company_id) REFERENCES companies(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE system_applications (
    id INT AUTO_INCREMENT PRIMARY KEY,
    business_system_id INT NOT NULL,
    application_id INT NOT NULL,
    role VARCHAR(120) NULL,
    notes TEXT NULL,
    CONSTRAINT fk_system_applications_system FOREIGN KEY (business_system_id) REFERENCES business_systems(id) ON DELETE CASCADE,
    CONSTRAINT fk_system_applications_application FOREIGN KEY (application_id) REFERENCES applications(id) ON DELETE CASCADE,
    UNIQUE KEY uq_system_applications (business_system_id, application_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE network_links (
    id INT AUTO_INCREMENT PRIMARY KEY,
    vlan_id INT NULL,
    from_device_id INT NOT NULL,
    to_device_id INT NOT NULL,
    name VARCHAR(190) NOT NULL,
    from_port VARCHAR(80) NULL,
    to_port VARCHAR(80) NULL,
    notes TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_network_links_vlan FOREIGN KEY (vlan_id) REFERENCES vlans(id) ON DELETE SET NULL,
    CONSTRAINT fk_network_links_from FOREIGN KEY (from_device_id) REFERENCES network_devices(id) ON DELETE CASCADE,
    CONSTRAINT fk_network_links_to FOREIGN KEY (to_device_id) REFERENCES network_devices(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE system_paths (
    id INT AUTO_INCREMENT PRIMARY KEY,
    business_system_id INT NOT NULL,
    sequence_no INT NOT NULL,
    from_label VARCHAR(190) NOT NULL,
    to_label VARCHAR(190) NOT NULL,
    via_device_id INT NULL,
    vlan_id INT NULL,
    protocol VARCHAR(80) NULL,
    port INT NULL,
    notes TEXT NULL,
    CONSTRAINT fk_system_paths_system FOREIGN KEY (business_system_id) REFERENCES business_systems(id) ON DELETE CASCADE,
    CONSTRAINT fk_system_paths_device FOREIGN KEY (via_device_id) REFERENCES network_devices(id) ON DELETE SET NULL,
    CONSTRAINT fk_system_paths_vlan FOREIGN KEY (vlan_id) REFERENCES vlans(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
