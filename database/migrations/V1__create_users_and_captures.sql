CREATE TABLE users (
    id UUID NOT NULL,
    email VARCHAR(254) NOT NULL,
    password_hash TEXT NOT NULL,
    first_name VARCHAR(100) NOT NULL,
    last_name VARCHAR(100) NOT NULL,
    role VARCHAR(10) NOT NULL,
    active BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT pk_users PRIMARY KEY (id),
    CONSTRAINT ck_users_role CHECK (role IN ('ADMIN', 'USER'))
);

CREATE TABLE captures (
    id UUID NOT NULL,
    owner_id UUID NOT NULL,
    original_filename VARCHAR(255) NOT NULL,
    file_format VARCHAR(10) NOT NULL,
    storage_key TEXT NOT NULL,
    size_bytes BIGINT NOT NULL,
    sha256 VARCHAR(64) NOT NULL,
    status VARCHAR(20) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    deleted_at TIMESTAMPTZ,
    CONSTRAINT pk_captures PRIMARY KEY (id),
    CONSTRAINT uq_captures_id_owner UNIQUE (id, owner_id),
    CONSTRAINT uq_captures_storage_key UNIQUE (storage_key),
    CONSTRAINT fk_captures_owner FOREIGN KEY (owner_id)
        REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT ck_captures_file_format CHECK (file_format IN ('PCAP', 'PCAPNG')),
    CONSTRAINT ck_captures_status CHECK (status IN ('AVAILABLE', 'DELETED')),
    CONSTRAINT ck_captures_status_deleted_at CHECK (
        (status = 'AVAILABLE' AND deleted_at IS NULL)
        OR (status = 'DELETED' AND deleted_at IS NOT NULL)
    ),
    CONSTRAINT ck_captures_size_positive CHECK (size_bytes > 0),
    CONSTRAINT ck_captures_sha256 CHECK (sha256 ~ '^[0-9A-Fa-f]{64}$'),
    CONSTRAINT ck_captures_storage_key_relative CHECK (
        storage_key <> ''
        AND storage_key !~ '(^/|(^|/)\.\.(/|$))'
    )
);

COMMENT ON TABLE captures IS
    'Stores capture metadata; PCAP and PCAPNG bytes live in the captures volume.';
COMMENT ON CONSTRAINT uq_captures_id_owner ON captures IS
    'Supports the composite ownership foreign key from analyses.';
COMMENT ON COLUMN captures.storage_key IS
    'Relative path within the captures volume, never an absolute filesystem path.';
