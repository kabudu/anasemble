//! Transactional adapters for bounded production state.
//!
//! The adapters deliberately support finite, declared resources. They refuse
//! snapshots that exceed their bounds or cannot be shown to be stable.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use aws_sdk_s3::{
    Client as S3Client,
    config::{BehaviorVersion, Credentials, Region, timeout::TimeoutConfig},
    primitives::ByteStream,
};
use postgres::{Client, IsolationLevel, NoTls};
use redis::{Commands, Connection};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tokio_postgres_rustls::MakeRustlsConnect;
use url::{Host, Url};

use crate::canonical::{bytes_digest, digest};
use crate::model::Error;
use crate::protocol::RecoveryResult;

pub const MAX_STATE_ITEMS: usize = 10_000;
pub const MAX_STATE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "kebab-case")]
pub enum BackendKind {
    PostgreSql,
    S3Compatible,
    RedisStream,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StateSchema {
    pub backend: BackendKind,
    pub resource: String,
    pub definition: String,
    pub invariants: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StateItem {
    pub key: String,
    pub fields: BTreeMap<String, String>,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StateSnapshot {
    pub version: String,
    pub schema: StateSchema,
    pub consistency: String,
    pub items: Vec<StateItem>,
    pub schema_sha256: String,
    pub data_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MigrationPlan {
    pub version: String,
    pub backend: BackendKind,
    pub source_schema_sha256: String,
    pub target_resource: String,
    pub operations: Vec<String>,
    pub rollback_strategy: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RestoreReceipt {
    pub backend: BackendKind,
    pub target_resource: String,
    pub snapshot_sha256: String,
    pub migration_sha256: String,
    pub verified_data_sha256: String,
    pub rollback_token: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ActivationStateBinding {
    pub backend: BackendKind,
    pub resource: String,
    pub schema_sha256: String,
    pub snapshot_sha256: String,
    pub migration_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ActivationPlan {
    pub version: String,
    pub candidate_sha256: String,
    pub certificate_sha256: String,
    pub service_manifest_sha256: String,
    pub states: Vec<ActivationStateBinding>,
    pub plan_sha256: String,
}

pub trait TransactionalStateAdapter {
    fn discover(&mut self) -> Result<StateSchema, Error>;
    fn snapshot(&mut self) -> Result<StateSnapshot, Error>;
    fn plan(&mut self, snapshot: &StateSnapshot, target: &str) -> Result<MigrationPlan, Error>;
    fn restore(
        &mut self,
        snapshot: &StateSnapshot,
        plan: &MigrationPlan,
    ) -> Result<RestoreReceipt, Error>;
    fn verify(&mut self, snapshot: &StateSnapshot, target: &str) -> Result<(), Error>;
    fn rollback(&mut self, receipt: &RestoreReceipt) -> Result<(), Error>;
    fn verify_receipt(&mut self, receipt: &RestoreReceipt) -> Result<(), Error>;
    fn commit(&mut self, receipt: &RestoreReceipt) -> Result<(), Error>;
}

pub fn bind_activation_plan(
    recovery: &RecoveryResult,
    service_manifest_sha256: &str,
    states: &[(&StateSnapshot, &MigrationPlan)],
) -> Result<ActivationPlan, Error> {
    let RecoveryResult::Certified {
        candidate,
        certificate,
        ..
    } = recovery
    else {
        return Err(invalid("activation requires a certified recovery"));
    };
    require_digest(service_manifest_sha256)?;
    let certificate_value = serde_json::to_value(certificate)?;
    if certificate_value
        .get("service_manifest_digest")
        .and_then(serde_json::Value::as_str)
        != Some(service_manifest_sha256)
    {
        return Err(invalid(
            "activation service manifest is not bound to the recovery certificate",
        ));
    }
    if states.is_empty() || states.len() > 16 {
        return Err(invalid("activation requires one to sixteen state bindings"));
    }
    let mut bindings = Vec::with_capacity(states.len());
    let mut unique = BTreeSet::new();
    for (snapshot, migration) in states {
        validate_snapshot(snapshot)?;
        validate_plan(snapshot, migration)?;
        let identity = (
            snapshot.schema.backend.clone(),
            migration.target_resource.clone(),
        );
        if !unique.insert(identity) {
            return Err(invalid("activation state resources must be unique"));
        }
        bindings.push(ActivationStateBinding {
            backend: snapshot.schema.backend.clone(),
            resource: migration.target_resource.clone(),
            schema_sha256: snapshot.schema_sha256.clone(),
            snapshot_sha256: digest(snapshot)?,
            migration_sha256: digest(migration)?,
        });
    }
    bindings.sort_by(|left, right| {
        (&left.backend, &left.resource).cmp(&(&right.backend, &right.resource))
    });
    let mut plan = ActivationPlan {
        version: "activation-plan-v1".into(),
        candidate_sha256: digest(candidate.as_ref())?,
        certificate_sha256: digest(certificate)?,
        service_manifest_sha256: service_manifest_sha256.into(),
        states: bindings,
        plan_sha256: String::new(),
    };
    plan.plan_sha256 = digest(&plan)?;
    Ok(plan)
}

pub fn validate_activation_plan(plan: &ActivationPlan) -> Result<(), Error> {
    if plan.version != "activation-plan-v1" || plan.states.is_empty() || plan.states.len() > 16 {
        return Err(invalid("activation plan version or state count is invalid"));
    }
    for value in [
        &plan.candidate_sha256,
        &plan.certificate_sha256,
        &plan.service_manifest_sha256,
        &plan.plan_sha256,
    ] {
        require_digest(value)?;
    }
    let mut resources = BTreeSet::new();
    for state in &plan.states {
        if !resources.insert((&state.backend, &state.resource)) {
            return Err(invalid("activation plan resources must be unique"));
        }
        for value in [
            &state.schema_sha256,
            &state.snapshot_sha256,
            &state.migration_sha256,
        ] {
            require_digest(value)?;
        }
    }
    let mut unsigned = plan.clone();
    let expected = std::mem::take(&mut unsigned.plan_sha256);
    if digest(&unsigned)? != expected {
        return Err(invalid("activation plan digest is invalid"));
    }
    Ok(())
}

pub struct PostgresAdapter {
    client: Client,
    source_schema: String,
}

#[derive(Deserialize, Serialize)]
struct PgSchema {
    tables: Vec<PgTable>,
}
#[derive(Deserialize, Serialize)]
struct PgTable {
    name: String,
    columns: Vec<PgColumn>,
    constraints: Vec<PgConstraint>,
}
#[derive(Deserialize, Serialize)]
struct PgColumn {
    name: String,
    data_type: String,
    nullable: bool,
}
#[derive(Deserialize, Serialize)]
struct PgConstraint {
    name: String,
    definition: String,
}

impl PostgresAdapter {
    pub fn connect(connection: &str, source_schema: &str) -> Result<Self, Error> {
        validate_identifier(source_schema)?;
        validate_loopback_postgres(connection)?;
        Ok(Self {
            client: Client::connect(connection, NoTls).map_err(backend)?,
            source_schema: source_schema.into(),
        })
    }

    pub fn connect_tls(
        connection: &str,
        source_schema: &str,
        ca_pem: &[u8],
    ) -> Result<Self, Error> {
        validate_identifier(source_schema)?;
        validate_remote_postgres(connection)?;
        if ca_pem.is_empty() || ca_pem.len() > 64 * 1024 {
            return Err(invalid("PostgreSQL TLS CA bundle is empty or too large"));
        }
        let mut roots = RootCertStore::empty();
        let certificates = CertificateDer::pem_slice_iter(ca_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid("PostgreSQL TLS CA bundle is malformed"))?;
        if certificates.is_empty() {
            return Err(invalid("PostgreSQL TLS CA bundle contains no certificates"));
        }
        for certificate in certificates {
            roots
                .add(certificate)
                .map_err(|_| invalid("PostgreSQL TLS CA certificate is invalid"))?;
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| invalid("PostgreSQL TLS protocol configuration is invalid"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client =
            Client::connect(connection, MakeRustlsConnect::new(tls)).map_err(backend)?;
        client
            .batch_execute("SET statement_timeout = '30s'; SET lock_timeout = '10s';")
            .map_err(backend)?;
        Ok(Self {
            client,
            source_schema: source_schema.into(),
        })
    }

    fn snapshot_schema(&mut self, schema: &str) -> Result<StateSchema, Error> {
        let rows = self.client.query(
            "SELECT table_name, column_name, data_type, is_nullable, ordinal_position FROM information_schema.columns WHERE table_schema=$1 ORDER BY table_name, ordinal_position LIMIT 10001",
            &[&schema],
        ).map_err(backend)?;
        if rows.is_empty() {
            return Err(invalid("PostgreSQL schema has no discoverable tables"));
        }
        if rows.len() > MAX_STATE_ITEMS {
            return Err(invalid("PostgreSQL schema exceeds metadata item bound"));
        }
        let mut tables = BTreeMap::<String, PgTable>::new();
        for row in rows {
            let data_type: String = row.get(2);
            if !matches!(
                data_type.as_str(),
                "bigint" | "integer" | "text" | "boolean" | "bytea"
            ) {
                return Err(invalid(
                    "PostgreSQL schema contains an unsupported column type",
                ));
            }
            let table: String = row.get(0);
            let column: String = row.get(1);
            validate_identifier(&table)?;
            validate_identifier(&column)?;
            tables
                .entry(table.clone())
                .or_insert_with(|| PgTable {
                    name: table,
                    columns: Vec::new(),
                    constraints: Vec::new(),
                })
                .columns
                .push(PgColumn {
                    name: column,
                    data_type,
                    nullable: row.get::<_, String>(3) == "YES",
                });
        }
        let constraints = self.client.query(
            "SELECT t.relname, c.conname, pg_get_constraintdef(c.oid) FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_namespace n ON n.oid=t.relnamespace WHERE n.nspname=$1 AND c.contype IN ('p','u','f') ORDER BY t.relname,c.conname LIMIT 10001",
            &[&schema],
        ).map_err(backend)?;
        if constraints.len() > MAX_STATE_ITEMS {
            return Err(invalid("PostgreSQL schema exceeds constraint bound"));
        }
        let mut invariants = Vec::new();
        for row in constraints {
            let table: String = row.get(0);
            let name: String = row.get(1);
            let definition: String = row.get(2);
            validate_identifier(&name)?;
            tables
                .get_mut(&table)
                .ok_or_else(|| invalid("PostgreSQL constraint references an unknown table"))?
                .constraints
                .push(PgConstraint {
                    name: name.clone(),
                    definition: definition.clone(),
                });
            invariants.push(format!("{table}:{name}:{definition}"));
        }
        let definition = serde_json::to_string(&PgSchema {
            tables: tables.into_values().collect(),
        })?;
        Ok(StateSchema {
            backend: BackendKind::PostgreSql,
            resource: schema.into(),
            definition,
            invariants,
        })
    }

    fn capture(&mut self, schema: &str) -> Result<Vec<StateItem>, Error> {
        let tables = self.client.query("SELECT table_name FROM information_schema.tables WHERE table_schema=$1 AND table_type='BASE TABLE' ORDER BY table_name LIMIT 10001", &[&schema]).map_err(backend)?;
        if tables.len() > MAX_STATE_ITEMS {
            return Err(invalid("PostgreSQL schema exceeds table bound"));
        }
        let mut items = Vec::new();
        for table in tables {
            let table: String = table.get(0);
            validate_identifier(&table)?;
            let order: Option<String> = self.client.query_one("SELECT string_agg(quote_ident(a.attname), ',' ORDER BY array_position(i.indkey::smallint[],a.attnum)) FROM pg_index i JOIN pg_class t ON t.oid=i.indrelid JOIN pg_namespace n ON n.oid=t.relnamespace JOIN pg_attribute a ON a.attrelid=t.oid AND a.attnum=ANY(i.indkey) WHERE n.nspname=$1 AND t.relname=$2 AND i.indisprimary", &[&schema,&table]).map_err(backend)?.get(0);
            let order = order.ok_or_else(|| {
                invalid("PostgreSQL tables require a primary key for canonical snapshot order")
            })?;
            let query = format!(
                "COPY (SELECT * FROM {}.{} ORDER BY {}) TO STDOUT WITH (FORMAT binary)",
                quote(schema),
                quote(&table),
                order
            );
            let reader = self.client.copy_out(&query).map_err(backend)?;
            let payload = read_bounded(reader, MAX_STATE_BYTES, "PostgreSQL table")?;
            items.push(StateItem {
                key: table,
                fields: BTreeMap::new(),
                payload,
            });
            enforce_bounds(&items)?;
        }
        Ok(items)
    }
}

impl TransactionalStateAdapter for PostgresAdapter {
    fn discover(&mut self) -> Result<StateSchema, Error> {
        let source = self.source_schema.clone();
        self.snapshot_schema(&source)
    }

    fn snapshot(&mut self) -> Result<StateSnapshot, Error> {
        let source = self.source_schema.clone();
        let schema_before = self.snapshot_schema(&source)?;
        let mut transaction = self
            .client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .map_err(backend)?;
        let tables = transaction.query("SELECT table_name FROM information_schema.tables WHERE table_schema=$1 AND table_type='BASE TABLE' ORDER BY table_name LIMIT 10001", &[&source]).map_err(backend)?;
        if tables.len() > MAX_STATE_ITEMS {
            return Err(invalid("PostgreSQL schema exceeds table bound"));
        }
        let mut items = Vec::new();
        for row in tables {
            let table: String = row.get(0);
            validate_identifier(&table)?;
            let order: Option<String> = transaction.query_one("SELECT string_agg(quote_ident(a.attname), ',' ORDER BY array_position(i.indkey::smallint[],a.attnum)) FROM pg_index i JOIN pg_class t ON t.oid=i.indrelid JOIN pg_namespace n ON n.oid=t.relnamespace JOIN pg_attribute a ON a.attrelid=t.oid AND a.attnum=ANY(i.indkey) WHERE n.nspname=$1 AND t.relname=$2 AND i.indisprimary", &[&source,&table]).map_err(backend)?.get(0);
            let order = order.ok_or_else(|| {
                invalid("PostgreSQL tables require a primary key for canonical snapshot order")
            })?;
            let query = format!(
                "COPY (SELECT * FROM {}.{} ORDER BY {}) TO STDOUT WITH (FORMAT binary)",
                quote(&source),
                quote(&table),
                order
            );
            let reader = transaction.copy_out(&query).map_err(backend)?;
            let payload = read_bounded(reader, MAX_STATE_BYTES, "PostgreSQL table")?;
            items.push(StateItem {
                key: table,
                fields: BTreeMap::new(),
                payload,
            });
            enforce_bounds(&items)?;
        }
        transaction.commit().map_err(backend)?;
        let schema = self.snapshot_schema(&source)?;
        if schema != schema_before {
            return Err(invalid(
                "PostgreSQL schema mutated during snapshot; retry after quiescing migrations",
            ));
        }
        let mut snapshot = StateSnapshot {
            version: "state-snapshot-v1".into(),
            schema,
            consistency: "PostgreSQL REPEATABLE READ read-only transaction".into(),
            items,
            schema_sha256: String::new(),
            data_sha256: String::new(),
        };
        seal_snapshot(&mut snapshot)?;
        Ok(snapshot)
    }

    fn plan(&mut self, snapshot: &StateSnapshot, target: &str) -> Result<MigrationPlan, Error> {
        validate_snapshot(snapshot)?;
        validate_identifier(target)?;
        if snapshot.schema.backend != BackendKind::PostgreSql {
            return Err(invalid("snapshot backend does not match PostgreSQL"));
        }
        Ok(MigrationPlan {
            version: "state-migration-v1".into(),
            backend: BackendKind::PostgreSql,
            source_schema_sha256: snapshot.schema_sha256.clone(),
            target_resource: target.into(),
            operations: vec![
                "clone source schema DDL into staging schema".into(),
                "COPY binary rows into staging tables".into(),
                "validate constraints and compare canonical snapshot".into(),
                "atomically swap target and staging schemas".into(),
            ],
            rollback_strategy: "transactional schema rename retains the prior target".into(),
        })
    }

    fn restore(
        &mut self,
        snapshot: &StateSnapshot,
        plan: &MigrationPlan,
    ) -> Result<RestoreReceipt, Error> {
        validate_plan(snapshot, plan)?;
        validate_identifier(&plan.target_resource)?;
        let target = &plan.target_resource;
        let stage = format!("{target}_anasemble_stage");
        let rollback = format!("{target}_anasemble_rollback");
        for name in [&stage, &rollback] {
            validate_identifier(name)?;
        }
        let mut tx = self.client.transaction().map_err(backend)?;
        let exists: bool = tx
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM information_schema.schemata WHERE schema_name=$1)",
                &[&stage],
            )
            .map_err(backend)?
            .get(0);
        if exists {
            return Err(invalid(
                "stale PostgreSQL staging schema requires operator action",
            ));
        }
        tx.batch_execute(&format!("CREATE SCHEMA {};", quote(&stage)))
            .map_err(backend)?;
        let schema: PgSchema = serde_json::from_str(&snapshot.schema.definition)?;
        if schema.tables.len() != snapshot.items.len() {
            return Err(invalid("PostgreSQL schema and data table sets diverge"));
        }
        for table in &schema.tables {
            validate_identifier(&table.name)?;
            let mut columns = Vec::new();
            for column in &table.columns {
                validate_identifier(&column.name)?;
                if !matches!(
                    column.data_type.as_str(),
                    "bigint" | "integer" | "text" | "boolean" | "bytea"
                ) {
                    return Err(invalid("PostgreSQL snapshot contains an unsupported type"));
                }
                columns.push(format!(
                    "{} {}{}",
                    quote(&column.name),
                    column.data_type,
                    if column.nullable { "" } else { " NOT NULL" }
                ));
            }
            tx.batch_execute(&format!(
                "CREATE TABLE {}.{} ({});",
                quote(&stage),
                quote(&table.name),
                columns.join(",")
            ))
            .map_err(backend)?;
        }
        for item in &snapshot.items {
            validate_identifier(&item.key)?;
            let sql = format!(
                "COPY {}.{} FROM STDIN WITH (FORMAT binary)",
                quote(&stage),
                quote(&item.key)
            );
            let mut writer = tx.copy_in(&sql).map_err(backend)?;
            writer.write_all(&item.payload).map_err(Error::Io)?;
            writer.finish().map_err(backend)?;
        }
        for table in &schema.tables {
            for constraint in &table.constraints {
                let definition = constraint.definition.replace(
                    &format!("{}.", snapshot.schema.resource),
                    &format!("{stage}."),
                );
                tx.batch_execute(&format!(
                    "ALTER TABLE {}.{} ADD CONSTRAINT {} {};",
                    quote(&stage),
                    quote(&table.name),
                    quote(&constraint.name),
                    definition
                ))
                .map_err(backend)?;
            }
        }
        let target_exists: bool = tx
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM information_schema.schemata WHERE schema_name=$1)",
                &[target],
            )
            .map_err(backend)?
            .get(0);
        let rollback_exists: bool = tx
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM information_schema.schemata WHERE schema_name=$1)",
                &[&rollback],
            )
            .map_err(backend)?
            .get(0);
        if rollback_exists {
            return Err(invalid(
                "stale PostgreSQL rollback schema requires operator action",
            ));
        }
        if target_exists {
            tx.batch_execute(&format!(
                "ALTER SCHEMA {} RENAME TO {};",
                quote(target),
                quote(&rollback)
            ))
            .map_err(backend)?;
        }
        tx.batch_execute(&format!(
            "ALTER SCHEMA {} RENAME TO {};",
            quote(&stage),
            quote(target)
        ))
        .map_err(backend)?;
        tx.commit().map_err(backend)?;
        let restore_receipt = receipt(
            snapshot,
            plan,
            if target_exists {
                rollback
            } else {
                String::new()
            },
        )?;
        if let Err(error) = self.verify(snapshot, target) {
            if !restore_receipt.rollback_token.is_empty() {
                self.rollback(&restore_receipt)?;
            }
            return Err(error);
        }
        Ok(restore_receipt)
    }

    fn verify(&mut self, snapshot: &StateSnapshot, target: &str) -> Result<(), Error> {
        let items = self.capture(target)?;
        if data_digest(&items)? != snapshot.data_sha256 {
            return Err(invalid("PostgreSQL restore verification failed"));
        }
        Ok(())
    }

    fn rollback(&mut self, receipt: &RestoreReceipt) -> Result<(), Error> {
        if receipt.backend != BackendKind::PostgreSql || receipt.rollback_token.is_empty() {
            return Err(invalid("PostgreSQL rollback is unavailable"));
        }
        validate_identifier(&receipt.target_resource)?;
        validate_identifier(&receipt.rollback_token)?;
        let failed = format!("{}_anasemble_failed", receipt.target_resource);
        validate_identifier(&failed)?;
        self.client.batch_execute(&format!("BEGIN; DROP SCHEMA IF EXISTS {} CASCADE; ALTER SCHEMA {} RENAME TO {}; ALTER SCHEMA {} RENAME TO {}; COMMIT;",quote(&failed),quote(&receipt.target_resource),quote(&failed),quote(&receipt.rollback_token),quote(&receipt.target_resource))).map_err(backend)
    }

    fn verify_receipt(&mut self, receipt: &RestoreReceipt) -> Result<(), Error> {
        validate_restore_receipt(receipt, BackendKind::PostgreSql)?;
        if data_digest(&self.capture(&receipt.target_resource)?)? != receipt.verified_data_sha256 {
            return Err(invalid("PostgreSQL active state changed after recovery"));
        }
        Ok(())
    }

    fn commit(&mut self, receipt: &RestoreReceipt) -> Result<(), Error> {
        self.verify_receipt(receipt)?;
        if receipt.rollback_token.is_empty() {
            return Ok(());
        }
        self.client
            .batch_execute(&format!(
                "DROP SCHEMA IF EXISTS {} CASCADE;",
                quote(&receipt.rollback_token)
            ))
            .map_err(backend)
    }
}

pub struct S3Adapter {
    store: S3Client,
    bucket: String,
    runtime: tokio::runtime::Runtime,
    prefix: String,
}

impl S3Adapter {
    pub fn connect(
        endpoint: &str,
        region: &str,
        bucket: &str,
        access_key: &str,
        secret_key: &str,
        prefix: &str,
    ) -> Result<Self, Error> {
        Self::connect_with_token(
            endpoint, region, bucket, access_key, secret_key, None, prefix,
        )
    }

    pub fn connect_with_token(
        endpoint: &str,
        region: &str,
        bucket: &str,
        access_key: &str,
        secret_key: &str,
        session_token: Option<&str>,
        prefix: &str,
    ) -> Result<Self, Error> {
        validate_prefix(prefix)?;
        let loopback_http =
            endpoint.starts_with("http://127.0.0.1:") || endpoint.starts_with("http://localhost:");
        if !loopback_http && !endpoint.starts_with("https://") {
            return Err(invalid(
                "S3-compatible endpoints require HTTPS except for loopback evaluation",
            ));
        }
        if session_token == Some("") || bucket.is_empty() || bucket.contains('/') {
            return Err(invalid("invalid S3 bucket or session token"));
        }
        let target = url::Url::parse(endpoint).map_err(backend)?;
        if !target.username().is_empty()
            || target.password().is_some()
            || target.query().is_some()
            || target.fragment().is_some()
            || (loopback_http && !matches!(target.host_str(), Some("127.0.0.1" | "localhost")))
        {
            return Err(invalid("invalid S3 endpoint"));
        }
        let credentials = Credentials::new(
            access_key,
            secret_key,
            session_token.map(str::to_owned),
            None,
            "anasemble",
        );
        let config = aws_sdk_s3::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .endpoint_url(endpoint)
            .region(Region::new(region.to_owned()))
            .credentials_provider(credentials)
            .force_path_style(true)
            .timeout_config(
                TimeoutConfig::builder()
                    .operation_timeout(Duration::from_secs(30))
                    .build(),
            )
            .build();
        let store = S3Client::from_conf(config);
        let runtime = tokio::runtime::Runtime::new().map_err(Error::Io)?;
        Ok(Self {
            store,
            bucket: bucket.into(),
            runtime,
            prefix: prefix.into(),
        })
    }
    pub fn put_object(&self, key: &str, payload: &[u8]) -> Result<(), Error> {
        if payload.len() > MAX_STATE_BYTES {
            return Err(invalid("S3 object exceeds state byte bound"));
        }
        validate_key(key)?;
        self.runtime
            .block_on(
                self.store
                    .put_object()
                    .bucket(&self.bucket)
                    .key(key)
                    .body(ByteStream::from(payload.to_vec()))
                    .send(),
            )
            .map_err(backend)?;
        Ok(())
    }
    pub fn get_object(&self, key: &str) -> Result<Vec<u8>, Error> {
        validate_key(key)?;
        self.runtime.block_on(async {
            let mut response = self
                .store
                .get_object()
                .bucket(&self.bucket)
                .key(key)
                .send()
                .await
                .map_err(backend)?;
            let size = response
                .content_length()
                .and_then(|v| usize::try_from(v).ok())
                .filter(|v| *v <= MAX_STATE_BYTES)
                .ok_or_else(|| invalid("invalid S3 object size"))?;
            let mut data = Vec::new();
            while let Some(chunk) = response.body.try_next().await.map_err(backend)? {
                if chunk.len() > size - data.len() {
                    return Err(invalid("S3 object exceeded its bounded metadata size"));
                }
                data.extend_from_slice(&chunk);
            }
            if data.len() != size {
                return Err(invalid("truncated S3 object"));
            }
            Ok(data)
        })
    }
    fn metadata(&self, prefix: &str) -> Result<BTreeMap<String, String>, Error> {
        validate_prefix(prefix)?;
        let mut objects = BTreeMap::new();
        let mut token = None;
        loop {
            let page = self
                .runtime
                .block_on(
                    self.store
                        .list_objects_v2()
                        .bucket(&self.bucket)
                        .prefix(prefix)
                        .set_continuation_token(token)
                        .max_keys(1000)
                        .send(),
                )
                .map_err(backend)?;
            for object in page.contents() {
                let key = object.key().ok_or_else(|| invalid("missing S3 key"))?;
                validate_key(key)?;
                if !key.starts_with(prefix)
                    || objects.len() >= MAX_STATE_ITEMS
                    || objects
                        .insert(key.into(), object.e_tag().unwrap_or_default().into())
                        .is_some()
                {
                    return Err(invalid("invalid or oversized S3 listing"));
                }
            }
            match page.is_truncated() {
                Some(false) => return Ok(objects),
                Some(true) if !page.contents().is_empty() => {
                    token = Some(
                        page.next_continuation_token()
                            .filter(|t| !t.is_empty())
                            .ok_or_else(|| invalid("missing S3 continuation token"))?
                            .to_owned(),
                    );
                }
                _ => return Err(invalid("incomplete S3 listing")),
            }
        }
    }

    fn capture(&self, prefix: &str) -> Result<Vec<StateItem>, Error> {
        let mut items = Vec::new();
        for (key, etag) in self.metadata(prefix)? {
            let payload = self.get_object(&key)?;
            let mut fields = BTreeMap::new();
            fields.insert("etag".into(), etag);
            items.push(StateItem {
                key,
                fields,
                payload,
            });
            enforce_bounds(&items)?;
        }
        items.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(items)
    }
    fn replace_prefix(&self, prefix: &str, items: &[StateItem]) -> Result<(), Error> {
        self.delete_prefix(prefix)?;
        for item in items {
            let suffix = item
                .key
                .strip_prefix(&self.prefix)
                .ok_or_else(|| invalid("S3 snapshot key escaped its declared prefix"))?;
            let key = format!("{prefix}{suffix}");
            self.put_object(&key, &item.payload)?;
        }
        Ok(())
    }
    fn restore_exact(&self, prefix: &str, items: &[StateItem]) -> Result<(), Error> {
        self.delete_prefix(prefix)?;
        for item in items {
            if !item.key.starts_with(prefix) {
                return Err(invalid("S3 rollback key escaped its prefix"));
            }
            self.put_object(&item.key, &item.payload)?;
        }
        Ok(())
    }
    fn delete_prefix(&self, prefix: &str) -> Result<(), Error> {
        for key in self.metadata(prefix)?.into_keys() {
            self.runtime
                .block_on(
                    self.store
                        .delete_object()
                        .bucket(&self.bucket)
                        .key(key)
                        .send(),
                )
                .map_err(backend)?;
        }
        Ok(())
    }
}

impl TransactionalStateAdapter for S3Adapter {
    fn discover(&mut self) -> Result<StateSchema, Error> {
        Ok(StateSchema {
            backend: BackendKind::S3Compatible,
            resource: self.prefix.clone(),
            definition: "ordered object keys, bytes, and ETags".into(),
            invariants: vec![
                "two listings around reads must match".into(),
                "keys remain within the declared prefix".into(),
            ],
        })
    }
    fn snapshot(&mut self) -> Result<StateSnapshot, Error> {
        let first = self.capture(&self.prefix)?;
        let second = self.capture(&self.prefix)?;
        if first != second {
            return Err(invalid(
                "S3 prefix mutated during snapshot; retry after quiescing writers",
            ));
        }
        let schema = self.discover()?;
        let mut snapshot = StateSnapshot {
            version: "state-snapshot-v1".into(),
            schema,
            consistency: "two-pass stable S3 listing and byte read; concurrent mutation is refused"
                .into(),
            items: first,
            schema_sha256: String::new(),
            data_sha256: String::new(),
        };
        seal_snapshot(&mut snapshot)?;
        Ok(snapshot)
    }
    fn plan(&mut self, snapshot: &StateSnapshot, target: &str) -> Result<MigrationPlan, Error> {
        validate_snapshot(snapshot)?;
        validate_prefix(target)?;
        Ok(MigrationPlan {
            version: "state-migration-v1".into(),
            backend: BackendKind::S3Compatible,
            source_schema_sha256: snapshot.schema_sha256.clone(),
            target_resource: target.into(),
            operations: vec![
                "copy prior target to rollback prefix".into(),
                "replace target objects".into(),
                "verify bytes and key set".into(),
            ],
            rollback_strategy: "S3-native object copies retained under a unique rollback prefix"
                .into(),
        })
    }
    fn restore(
        &mut self,
        snapshot: &StateSnapshot,
        plan: &MigrationPlan,
    ) -> Result<RestoreReceipt, Error> {
        validate_plan(snapshot, plan)?;
        let rollback = format!(
            "anasemble-rollback/{}/",
            bytes_digest(plan.target_resource.as_bytes())
        );
        if !self.capture(&rollback)?.is_empty() {
            return Err(invalid("stale S3 rollback prefix requires operator action"));
        }
        let previous = self.capture(&plan.target_resource)?;
        for item in &previous {
            let suffix = item
                .key
                .strip_prefix(&plan.target_resource)
                .ok_or_else(|| invalid("invalid S3 target key"))?;
            self.put_object(&format!("{rollback}{suffix}"), &item.payload)?;
        }
        if let Err(error) = self
            .replace_prefix(&plan.target_resource, &snapshot.items)
            .and_then(|()| self.verify(snapshot, &plan.target_resource))
        {
            self.restore_exact(&plan.target_resource, &previous)?;
            return Err(error);
        }
        receipt(snapshot, plan, rollback)
    }
    fn verify(&mut self, snapshot: &StateSnapshot, target: &str) -> Result<(), Error> {
        let mut items = self.capture(target)?;
        for item in &mut items {
            let suffix = item
                .key
                .strip_prefix(target)
                .ok_or_else(|| invalid("S3 verification key escaped prefix"))?;
            item.key = format!("{}{}", snapshot.schema.resource, suffix);
        }
        if data_digest(&items)? != snapshot.data_sha256 {
            return Err(invalid("S3 restore verification failed"));
        }
        Ok(())
    }
    fn rollback(&mut self, receipt: &RestoreReceipt) -> Result<(), Error> {
        if receipt.backend != BackendKind::S3Compatible || receipt.rollback_token.is_empty() {
            return Err(invalid("S3 rollback is unavailable"));
        }
        let old = self.capture(&receipt.rollback_token)?;
        let mut source_items = old;
        for item in &mut source_items {
            let suffix = item
                .key
                .strip_prefix(&receipt.rollback_token)
                .ok_or_else(|| invalid("invalid S3 rollback key"))?;
            item.key = format!("{}{}", self.prefix, suffix);
        }
        self.replace_prefix(&receipt.target_resource, &source_items)?;
        self.replace_prefix(&receipt.rollback_token, &[])
    }

    fn verify_receipt(&mut self, receipt: &RestoreReceipt) -> Result<(), Error> {
        validate_restore_receipt(receipt, BackendKind::S3Compatible)?;
        let mut items = self.capture(&receipt.target_resource)?;
        for item in &mut items {
            let suffix = item
                .key
                .strip_prefix(&receipt.target_resource)
                .ok_or_else(|| invalid("S3 active key escaped its target prefix"))?;
            item.key = format!("{}{}", self.prefix, suffix);
        }
        if data_digest(&items)? != receipt.verified_data_sha256 {
            return Err(invalid("S3 active state changed after recovery"));
        }
        Ok(())
    }

    fn commit(&mut self, receipt: &RestoreReceipt) -> Result<(), Error> {
        self.verify_receipt(receipt)?;
        if receipt.rollback_token.is_empty() {
            return Ok(());
        }
        self.delete_prefix(&receipt.rollback_token)
    }
}

#[derive(Deserialize, Serialize)]
struct RedisEntry {
    id: String,
    fields: Vec<(Vec<u8>, Vec<u8>)>,
}

#[derive(Deserialize, Serialize)]
struct RedisGroup {
    name: String,
    last_delivered_id: String,
}

pub struct RedisStreamAdapter {
    connection: Connection,
    stream: String,
}
impl RedisStreamAdapter {
    pub fn connect(url: &str, stream: &str) -> Result<Self, Error> {
        validate_redis_key(stream)?;
        if url.starts_with("rediss://") {
            validate_remote_redis(url)?;
        } else {
            validate_loopback_redis(url)?;
        }
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client = redis::Client::open(url).map_err(backend)?;
        let connection = client
            .get_connection_with_timeout(Duration::from_secs(10))
            .map_err(backend)?;
        connection
            .set_read_timeout(Some(Duration::from_secs(30)))
            .map_err(backend)?;
        connection
            .set_write_timeout(Some(Duration::from_secs(30)))
            .map_err(backend)?;
        Ok(Self {
            connection,
            stream: stream.into(),
        })
    }
    fn capture(&mut self, key: &str) -> Result<Vec<StateItem>, Error> {
        let estimated_bytes: Option<u64> = redis::cmd("MEMORY")
            .arg("USAGE")
            .arg(key)
            .query(&mut self.connection)
            .map_err(backend)?;
        if estimated_bytes.is_some_and(|size| size > MAX_STATE_BYTES as u64) {
            return Err(invalid("Redis stream exceeds state byte bound"));
        }
        let raw: redis::Value = redis::cmd("XRANGE")
            .arg(key)
            .arg("-")
            .arg("+")
            .arg("COUNT")
            .arg(MAX_STATE_ITEMS + 1)
            .query(&mut self.connection)
            .map_err(backend)?;
        let redis::Value::Array(entries) = raw else {
            return Err(invalid("Redis XRANGE returned an unexpected response"));
        };
        if entries.len() > MAX_STATE_ITEMS {
            return Err(invalid("Redis stream exceeds item bound"));
        }
        let mut items = Vec::with_capacity(entries.len());
        for entry in entries {
            let redis::Value::Array(mut parts) = entry else {
                return Err(invalid("Redis stream entry is malformed"));
            };
            if parts.len() != 2 {
                return Err(invalid("Redis stream entry has invalid arity"));
            }
            let fields_value = parts.pop().expect("length checked");
            let id_value = parts.pop().expect("length checked");
            let id = value_bytes(id_value).and_then(|v| {
                String::from_utf8(v).map_err(|_| invalid("Redis stream ID is not UTF-8"))
            })?;
            let redis::Value::Array(field_values) = fields_value else {
                return Err(invalid("Redis stream fields are malformed"));
            };
            if field_values.len() % 2 != 0 {
                return Err(invalid("Redis stream fields have invalid arity"));
            }
            let mut fields = Vec::new();
            let mut iter = field_values.into_iter();
            while let Some(name) = iter.next() {
                fields.push((
                    value_bytes(name)?,
                    value_bytes(iter.next().expect("even arity"))?,
                ));
            }
            let payload = serde_json::to_vec(&RedisEntry {
                id: id.clone(),
                fields,
            })?;
            items.push(StateItem {
                key: id,
                fields: BTreeMap::new(),
                payload,
            });
            enforce_bounds(&items)?;
        }
        let groups: redis::streams::StreamInfoGroupsReply =
            self.connection.xinfo_groups(key).map_err(backend)?;
        for group in groups.groups {
            if group.pending != 0 {
                return Err(invalid(
                    "Redis stream has pending consumer entries; snapshot refused",
                ));
            }
            let payload = serde_json::to_vec(&RedisGroup {
                name: group.name.clone(),
                last_delivered_id: group.last_delivered_id,
            })?;
            items.push(StateItem {
                key: format!("@group/{}", group.name),
                fields: BTreeMap::new(),
                payload,
            });
            enforce_bounds(&items)?;
        }
        items.sort_by(|left, right| left.key.cmp(&right.key));
        Ok(items)
    }
}
impl TransactionalStateAdapter for RedisStreamAdapter {
    fn discover(&mut self) -> Result<StateSchema, Error> {
        Ok(StateSchema {
            backend: BackendKind::RedisStream,
            resource: self.stream.clone(),
            definition: "Redis Stream ordered entry IDs and field/value pairs".into(),
            invariants: vec![
                "no pending consumer entries at snapshot".into(),
                "stream length and last-generated ID remain stable".into(),
            ],
        })
    }
    fn snapshot(&mut self) -> Result<StateSnapshot, Error> {
        let first = self.capture(&self.stream.clone())?;
        let second = self.capture(&self.stream.clone())?;
        if first != second {
            return Err(invalid(
                "Redis stream mutated during snapshot; retry after quiescing producers",
            ));
        }
        let schema = self.discover()?;
        let mut s = StateSnapshot {
            version: "state-snapshot-v1".into(),
            schema,
            consistency: "two-pass stable Redis Stream read with empty pending-entry lists".into(),
            items: first,
            schema_sha256: String::new(),
            data_sha256: String::new(),
        };
        seal_snapshot(&mut s)?;
        Ok(s)
    }
    fn plan(&mut self, s: &StateSnapshot, target: &str) -> Result<MigrationPlan, Error> {
        validate_snapshot(s)?;
        validate_redis_key(target)?;
        Ok(MigrationPlan {
            version: "state-migration-v1".into(),
            backend: BackendKind::RedisStream,
            source_schema_sha256: s.schema_sha256.clone(),
            target_resource: target.into(),
            operations: vec![
                "materialize stream in staging key".into(),
                "verify ordered entries".into(),
                "atomically rename target to rollback and staging to target".into(),
            ],
            rollback_strategy: "Redis atomic RENAME preserves the previous stream key".into(),
        })
    }
    fn restore(&mut self, s: &StateSnapshot, p: &MigrationPlan) -> Result<RestoreReceipt, Error> {
        validate_plan(s, p)?;
        let stage = format!("{}:anasemble:stage", p.target_resource);
        let rollback = format!("{}:anasemble:rollback", p.target_resource);
        validate_redis_key(&stage)?;
        validate_redis_key(&rollback)?;
        let stale: i64 = self.connection.exists(&stage).map_err(backend)?;
        let stale_rollback: i64 = self.connection.exists(&rollback).map_err(backend)?;
        if stale != 0 || stale_rollback != 0 {
            return Err(invalid(
                "stale Redis staging or rollback key requires operator action",
            ));
        }
        for item in &s.items {
            if item.key.starts_with("@group/") {
                continue;
            }
            let entry: RedisEntry = serde_json::from_slice(&item.payload)?;
            let mut command = redis::cmd("XADD");
            command.arg(&stage).arg(&entry.id);
            for (name, value) in entry.fields {
                command.arg(name).arg(value);
            }
            command
                .query::<String>(&mut self.connection)
                .map_err(backend)?;
        }
        for item in &s.items {
            if !item.key.starts_with("@group/") {
                continue;
            }
            let group: RedisGroup = serde_json::from_slice(&item.payload)?;
            redis::cmd("XGROUP")
                .arg("CREATE")
                .arg(&stage)
                .arg(group.name)
                .arg(group.last_delivered_id)
                .query::<()>(&mut self.connection)
                .map_err(backend)?;
        }
        let target_exists: i64 = self
            .connection
            .exists(&p.target_resource)
            .map_err(backend)?;
        let script = redis::Script::new(
            "if redis.call('EXISTS',KEYS[2])==1 then return redis.error_reply('rollback exists') end; if redis.call('EXISTS',KEYS[1])==1 then redis.call('RENAME',KEYS[1],KEYS[2]) end; redis.call('RENAME',KEYS[3],KEYS[1]); return 1",
        );
        script
            .key(&p.target_resource)
            .key(&rollback)
            .key(&stage)
            .invoke::<i64>(&mut self.connection)
            .map_err(backend)?;
        let restore_receipt = receipt(
            s,
            p,
            if target_exists != 0 {
                rollback
            } else {
                String::new()
            },
        )?;
        if let Err(error) = self.verify(s, &p.target_resource) {
            if !restore_receipt.rollback_token.is_empty() {
                self.rollback(&restore_receipt)?;
            }
            return Err(error);
        }
        Ok(restore_receipt)
    }
    fn verify(&mut self, s: &StateSnapshot, target: &str) -> Result<(), Error> {
        if data_digest(&self.capture(target)?)? != s.data_sha256 {
            return Err(invalid("Redis stream restore verification failed"));
        }
        Ok(())
    }
    fn rollback(&mut self, r: &RestoreReceipt) -> Result<(), Error> {
        if r.backend != BackendKind::RedisStream || r.rollback_token.is_empty() {
            return Err(invalid("Redis rollback is unavailable"));
        }
        redis::cmd("RENAME")
            .arg(&r.rollback_token)
            .arg(&r.target_resource)
            .query::<()>(&mut self.connection)
            .map_err(backend)
    }
    fn verify_receipt(&mut self, receipt: &RestoreReceipt) -> Result<(), Error> {
        validate_restore_receipt(receipt, BackendKind::RedisStream)?;
        if data_digest(&self.capture(&receipt.target_resource)?)? != receipt.verified_data_sha256 {
            return Err(invalid("Redis active state changed after recovery"));
        }
        Ok(())
    }
    fn commit(&mut self, receipt: &RestoreReceipt) -> Result<(), Error> {
        self.verify_receipt(receipt)?;
        if receipt.rollback_token.is_empty() {
            return Ok(());
        }
        redis::cmd("DEL")
            .arg(&receipt.rollback_token)
            .query::<i64>(&mut self.connection)
            .map(|_| ())
            .map_err(backend)
    }
}

fn seal_snapshot(snapshot: &mut StateSnapshot) -> Result<(), Error> {
    snapshot.schema_sha256 = digest(&snapshot.schema)?;
    snapshot.data_sha256 = data_digest(&snapshot.items)?;
    validate_snapshot(snapshot)
}
fn data_digest(items: &[StateItem]) -> Result<String, Error> {
    enforce_bounds(items)?;
    digest(&items.to_vec())
}
fn validate_snapshot(s: &StateSnapshot) -> Result<(), Error> {
    if s.version != "state-snapshot-v1"
        || s.schema_sha256 != digest(&s.schema)?
        || s.data_sha256 != data_digest(&s.items)?
    {
        return Err(invalid("state snapshot integrity is invalid"));
    }
    Ok(())
}

fn validate_loopback_postgres(connection: &str) -> Result<(), Error> {
    if connection.is_empty() || connection.chars().any(char::is_control) {
        return Err(invalid("PostgreSQL connection is invalid"));
    }
    let hosts: Vec<&str> = connection
        .split_ascii_whitespace()
        .filter_map(|part| part.strip_prefix("host="))
        .collect();
    if hosts.len() != 1 || !matches!(hosts[0], "127.0.0.1" | "localhost") {
        return Err(invalid(
            "the PostgreSQL adapter supports one loopback host only",
        ));
    }
    if connection
        .split_ascii_whitespace()
        .any(|part| part.starts_with("hostaddr=") || part.starts_with("sslmode="))
    {
        return Err(invalid(
            "PostgreSQL host overrides and TLS modes are unsupported",
        ));
    }
    Ok(())
}

fn validate_remote_postgres(connection: &str) -> Result<(), Error> {
    if connection.chars().any(char::is_control) {
        return Err(invalid("PostgreSQL TLS connection is invalid"));
    }
    let parsed =
        Url::parse(connection).map_err(|_| invalid("PostgreSQL TLS connection must be a URI"))?;
    if !matches!(parsed.scheme(), "postgres" | "postgresql")
        || parsed.username().is_empty()
        || parsed.password().is_none_or(str::is_empty)
        || parsed.fragment().is_some()
    {
        return Err(invalid(
            "PostgreSQL TLS URI requires credentials and no fragment",
        ));
    }
    let Host::Domain(host) = parsed
        .host()
        .ok_or_else(|| invalid("PostgreSQL TLS URI requires a hostname"))?
    else {
        return Err(invalid(
            "PostgreSQL TLS URI requires a DNS hostname for certificate verification",
        ));
    };
    if host.eq_ignore_ascii_case("localhost") || host.parse::<IpAddr>().is_ok() {
        return Err(invalid("PostgreSQL TLS URI requires a remote DNS hostname"));
    }
    let mut sslmode = None;
    let mut connect_timeout = None;
    for (key, value) in parsed.query_pairs() {
        match key.as_ref() {
            "sslmode" if sslmode.is_none() => sslmode = Some(value.into_owned()),
            "connect_timeout" if connect_timeout.is_none() => {
                connect_timeout = Some(value.parse::<u64>().unwrap_or(0))
            }
            _ => {
                return Err(invalid(
                    "PostgreSQL TLS URI contains an unsupported query parameter",
                ));
            }
        }
    }
    if sslmode.as_deref() != Some("require") || !matches!(connect_timeout, Some(1..=30)) {
        return Err(invalid(
            "PostgreSQL TLS URI requires sslmode=require and connect_timeout from 1 to 30 seconds",
        ));
    }
    Ok(())
}

fn validate_loopback_redis(url: &str) -> Result<(), Error> {
    let authority = url
        .strip_prefix("redis://")
        .and_then(|value| value.split('/').next())
        .and_then(|value| value.rsplit('@').next())
        .ok_or_else(|| invalid("Redis URL is invalid"))?;
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| invalid("Redis URL must include a loopback host and port"))?;
    if !matches!(host, "127.0.0.1" | "localhost")
        || port.is_empty()
        || !port.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(invalid("the Redis adapter supports loopback URLs only"));
    }
    Ok(())
}

fn validate_remote_redis(value: &str) -> Result<(), Error> {
    if value.chars().any(char::is_control) {
        return Err(invalid("Redis TLS URL is invalid"));
    }
    let parsed = Url::parse(value).map_err(|_| invalid("Redis TLS URL is invalid"))?;
    if parsed.scheme() != "rediss"
        || parsed.password().is_none_or(str::is_empty)
        || parsed.fragment().is_some()
        || parsed.query().is_some()
    {
        return Err(invalid(
            "Redis TLS URL requires authentication and no query or fragment",
        ));
    }
    let Host::Domain(host) = parsed
        .host()
        .ok_or_else(|| invalid("Redis TLS URL requires a hostname"))?
    else {
        return Err(invalid(
            "Redis TLS URL requires a DNS hostname for certificate verification",
        ));
    };
    if host.eq_ignore_ascii_case("localhost") || host.parse::<IpAddr>().is_ok() {
        return Err(invalid("Redis TLS URL requires a remote DNS hostname"));
    }
    if parsed.port().is_none() {
        return Err(invalid("Redis TLS URL requires an explicit port"));
    }
    Ok(())
}

fn validate_plan(s: &StateSnapshot, p: &MigrationPlan) -> Result<(), Error> {
    validate_snapshot(s)?;
    if p.version != "state-migration-v1"
        || p.backend != s.schema.backend
        || p.source_schema_sha256 != s.schema_sha256
        || p.operations.is_empty()
        || p.operations.len() > 16
        || p.rollback_strategy.is_empty()
    {
        return Err(invalid("state migration plan does not match its snapshot"));
    }
    Ok(())
}
fn validate_restore_receipt(receipt: &RestoreReceipt, backend: BackendKind) -> Result<(), Error> {
    if receipt.backend != backend {
        return Err(invalid("state restore receipt has the wrong backend"));
    }
    for value in [
        &receipt.snapshot_sha256,
        &receipt.migration_sha256,
        &receipt.verified_data_sha256,
    ] {
        require_digest(value)?;
    }
    Ok(())
}
fn receipt(
    s: &StateSnapshot,
    p: &MigrationPlan,
    rollback_token: String,
) -> Result<RestoreReceipt, Error> {
    Ok(RestoreReceipt {
        backend: p.backend.clone(),
        target_resource: p.target_resource.clone(),
        snapshot_sha256: digest(s)?,
        migration_sha256: digest(p)?,
        verified_data_sha256: s.data_sha256.clone(),
        rollback_token,
    })
}
fn enforce_bounds(items: &[StateItem]) -> Result<(), Error> {
    if items.len() > MAX_STATE_ITEMS
        || items
            .iter()
            .try_fold(0usize, |n, i| {
                n.checked_add(
                    i.key.len()
                        + i.payload.len()
                        + i.fields
                            .iter()
                            .map(|(k, v)| k.len() + v.len())
                            .sum::<usize>(),
                )
            })
            .is_none_or(|n| n > MAX_STATE_BYTES)
    {
        return Err(invalid("state snapshot exceeds item or byte bounds"));
    }
    Ok(())
}

fn read_bounded(reader: impl Read, maximum: usize, resource: &str) -> Result<Vec<u8>, Error> {
    let limit = u64::try_from(maximum)
        .map_err(|_| invalid("state byte bound is not representable"))?
        .saturating_add(1);
    let mut payload = Vec::with_capacity(maximum.min(1024 * 1024));
    reader
        .take(limit)
        .read_to_end(&mut payload)
        .map_err(Error::Io)?;
    if payload.len() > maximum {
        return Err(invalid(&format!("{resource} exceeds state byte bound")));
    }
    Ok(payload)
}
fn validate_identifier(v: &str) -> Result<(), Error> {
    if v.is_empty()
        || v.len() > 63
        || !v
            .bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_lowercase() || (!i.eq(&0) && b.is_ascii_digit()))
    {
        return Err(invalid(
            "database identifiers must be lowercase ASCII identifiers",
        ));
    }
    Ok(())
}
fn quote(v: &str) -> String {
    format!("\"{v}\"")
}
fn validate_prefix(v: &str) -> Result<(), Error> {
    if v.is_empty()
        || v.len() > 256
        || !v.ends_with('/')
        || v.starts_with('/')
        || v.contains("..")
        || v.chars().any(char::is_control)
    {
        return Err(invalid("S3 prefix is invalid"));
    }
    Ok(())
}
fn validate_redis_key(v: &str) -> Result<(), Error> {
    if v.is_empty() || v.len() > 256 || v.chars().any(char::is_control) {
        return Err(invalid("Redis key is invalid"));
    }
    Ok(())
}
fn require_digest(v: &str) -> Result<(), Error> {
    if v.len() != 64 || hex::decode(v).is_err() {
        return Err(invalid("expected a SHA-256 digest"));
    }
    Ok(())
}
fn invalid(message: &str) -> Error {
    Error::InvalidEvidence(message.into())
}
fn backend(error: impl std::fmt::Display) -> Error {
    Error::InvalidEvidence(format!("state backend error: {error}"))
}
fn value_bytes(value: redis::Value) -> Result<Vec<u8>, Error> {
    match value {
        redis::Value::BulkString(bytes) => Ok(bytes),
        redis::Value::SimpleString(text) => Ok(text.into_bytes()),
        _ => Err(invalid("Redis stream value is not binary data")),
    }
}
fn validate_key(key: &str) -> Result<(), Error> {
    if key.len() > 1024
        || key.chars().any(char::is_control)
        || key.split('/').any(|s| matches!(s, "" | "." | ".."))
    {
        return Err(invalid("invalid S3 key"));
    }
    Ok(())
}

#[cfg(test)]
mod transport_tests {
    use std::io::Cursor;

    use super::{
        read_bounded, validate_loopback_postgres, validate_loopback_redis,
        validate_remote_postgres, validate_remote_redis,
    };

    #[test]
    fn remote_and_override_state_transports_are_refused() {
        assert!(validate_loopback_postgres("host=127.0.0.1 port=5432").is_ok());
        assert!(validate_loopback_postgres("host=database.example port=5432").is_err());
        assert!(
            validate_loopback_postgres("host=localhost hostaddr=203.0.113.10 port=5432").is_err()
        );
        assert!(validate_loopback_redis("redis://127.0.0.1:6379/").is_ok());
        assert!(validate_loopback_redis("redis://cache.example:6379/").is_err());
        assert!(validate_loopback_redis("rediss://127.0.0.1:6379/").is_err());
    }

    #[test]
    fn remote_state_transports_require_authenticated_tls_and_dns_identity() {
        assert!(
            validate_remote_postgres(
                "postgresql://operator:secret@database.example:5432/service?sslmode=require&connect_timeout=10"
            )
            .is_ok()
        );
        for connection in [
            "postgresql://operator:secret@database.example:5432/service?sslmode=disable&connect_timeout=10",
            "postgresql://operator@database.example:5432/service?sslmode=require&connect_timeout=10",
            "postgresql://operator:secret@127.0.0.1:5432/service?sslmode=require&connect_timeout=10",
            "postgresql://operator:secret@database.example:5432/service?sslmode=require&connect_timeout=60",
            "postgresql://operator:secret@database.example:5432/service?sslmode=require&connect_timeout=10&hostaddr=127.0.0.1",
            "postgresql://operator:@database.example:5432/service?sslmode=require&connect_timeout=10",
            "postgresql://operator:secret@database.example:5432/service?sslmode=require&sslmode=disable&connect_timeout=10",
            "postgresql://operator:secret@database.example:5432/service?sslmode=require&connect_timeout=bad&connect_timeout=10",
        ] {
            assert!(
                validate_remote_postgres(connection).is_err(),
                "{connection}"
            );
        }

        assert!(validate_remote_redis("rediss://default:secret@cache.example:6379/").is_ok());
        for url in [
            "redis://default:secret@cache.example:6379/",
            "rediss://cache.example:6379/",
            "rediss://default:@cache.example:6379/",
            "rediss://default:secret@127.0.0.1:6379/",
            "rediss://default:secret@cache.example/",
            "rediss://default:secret@cache.example:6379/?insecure=true",
        ] {
            assert!(validate_remote_redis(url).is_err(), "{url}");
        }
    }

    #[test]
    fn bounded_reader_refuses_before_consuming_unbounded_state() {
        assert_eq!(
            read_bounded(Cursor::new(b"1234"), 4, "fixture").unwrap(),
            b"1234"
        );
        assert!(read_bounded(Cursor::new(b"12345"), 4, "fixture").is_err());
    }
}
