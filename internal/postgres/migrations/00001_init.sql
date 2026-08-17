-- +goose Up
create table if not exists identity_reputation (
    identifier_key text primary key,
    window_start   timestamptz not null,
    attempts       bigint      not null default 0,
    failures       bigint      not null default 0,
    last_ip        inet,
    updated_at     timestamptz not null default now()
);

create index if not exists identity_reputation_updated_at_idx
    on identity_reputation (updated_at desc);

create table if not exists blocked_identifiers (
    identifier_key text primary key,
    reason         text        not null default 'manual',
    note           text,
    expires_at     timestamptz,
    created_at     timestamptz not null default now()
);

-- +goose Down
drop table if exists blocked_identifiers;
drop index if exists identity_reputation_updated_at_idx;
drop table if exists identity_reputation;
