//! Durable launch and exact-resource state.

use std::{path::Path, sync::Mutex};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use thiserror::Error;

use crate::domain::{LaunchId, ProviderResourceId, RequestDigest, VmProvider};

/// Durable state for one CloudDeck launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchRecord {
    /// Stable launch UUID.
    pub launch_id: String,
    /// Provider selected for the launch.
    pub provider: VmProvider,
    /// Provider region or data-center slug.
    pub region: String,
    /// Full digest of the exact launch request.
    pub request_digest: String,
    /// Accepted provider identity, when known.
    pub provider_resource_id: Option<ProviderResourceId>,
    /// Exact Tailscale device identity, when discovered.
    pub tailscale_device_id: Option<String>,
    /// Whether the provider-specific network policy has been applied.
    pub policy_applied: bool,
    /// Spot instance request id recorded after a successful Spot launch.
    pub spot_instance_request_id: Option<String>,
    /// Durable submission state.
    pub state: LaunchState,
}

/// Durable state used to fence provider submissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchState {
    /// Reserved locally before an external create call.
    Reserved,
    /// Create was fenced and may have crossed an external acceptance boundary.
    Submitted,
    /// Exact provider identity was accepted.
    Accepted,
    /// Both exact compute and Tailscale identities were proved absent.
    Absent,
}

impl LaunchState {
    fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "reserved" => Ok(Self::Reserved),
            "submitted" => Ok(Self::Submitted),
            "accepted" => Ok(Self::Accepted),
            "absent" => Ok(Self::Absent),
            _ => Err(StoreError::Corrupt),
        }
    }
}

/// Result of reserving a launch identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reservation {
    /// A new durable launch reservation was created.
    New(LaunchRecord),
    /// An existing exact reservation was returned.
    Existing(LaunchRecord),
}

/// Durable state-store boundary used by the adapter.
pub trait StateStore: Send + Sync {
    /// Reserves a launch or returns the exact existing record.
    fn reserve(
        &self,
        launch_id: &LaunchId,
        provider: VmProvider,
        region: &str,
        request_digest: &RequestDigest,
    ) -> Result<Reservation, StoreError>;

    /// Marks the exact launch as fenced before an external create call.
    fn mark_submitted(&self, launch_id: &LaunchId) -> Result<(), StoreError>;

    /// Records an accepted exact provider resource id.
    fn record_provider_resource(
        &self,
        launch_id: &LaunchId,
        provider_resource_id: &ProviderResourceId,
    ) -> Result<(), StoreError>;

    /// Records an exact Tailscale device id after a safe deterministic observation.
    fn record_tailscale_device(
        &self,
        launch_id: &LaunchId,
        device_id: &str,
    ) -> Result<(), StoreError>;

    /// Records an exact Spot instance request id after a successful Spot launch.
    fn record_spot_instance_request(
        &self,
        launch_id: &LaunchId,
        spot_instance_request_id: &str,
    ) -> Result<(), StoreError>;

    /// Records that the provider-specific network policy is applied.
    fn mark_policy_applied(&self, launch_id: &LaunchId) -> Result<(), StoreError>;

    /// Removes a reservation that has not crossed an external submission boundary.
    fn release_reservation(&self, launch_id: &LaunchId) -> Result<(), StoreError>;

    /// Resets a definitely rejected submission to a retryable reservation.
    fn reset_submission(&self, launch_id: &LaunchId) -> Result<(), StoreError>;

    /// Returns a launch by its stable id.
    fn get(&self, launch_id: &LaunchId) -> Result<Option<LaunchRecord>, StoreError>;

    /// Returns a launch by one exact accepted provider id.
    fn get_by_provider_resource(
        &self,
        provider: VmProvider,
        provider_resource_id: &ProviderResourceId,
    ) -> Result<Option<LaunchRecord>, StoreError>;

    /// Commits exact compute and Tailscale absence.
    fn mark_absent(&self, launch_id: &LaunchId) -> Result<(), StoreError>;

    /// Returns the number of non-absent local launch reservations.
    fn active_launch_count(&self) -> Result<u32, StoreError>;

    /// Returns the configured local managed-device budget.
    fn managed_device_budget(&self) -> u32;
}

/// SQLite-backed durable state store.
pub struct SqliteStateStore {
    connection: Mutex<Connection>,
    managed_device_budget: u32,
}

impl SqliteStateStore {
    /// Opens or creates the state database and applies its schema.
    pub fn open(path: impl AsRef<Path>, managed_device_budget: u32) -> Result<Self, StoreError> {
        if managed_device_budget == 0 {
            return Err(StoreError::InvalidBudget);
        }
        let connection = Connection::open(path).map_err(StoreError::from)?;
        initialize(&connection)?;
        Ok(Self {
            connection: Mutex::new(connection),
            managed_device_budget,
        })
    }

    /// Creates an isolated in-memory state store for tests or embedding.
    pub fn in_memory(managed_device_budget: u32) -> Result<Self, StoreError> {
        if managed_device_budget == 0 {
            return Err(StoreError::InvalidBudget);
        }
        let connection = Connection::open_in_memory().map_err(StoreError::from)?;
        initialize(&connection)?;
        Ok(Self {
            connection: Mutex::new(connection),
            managed_device_budget,
        })
    }
}

impl StateStore for SqliteStateStore {
    fn reserve(
        &self,
        launch_id: &LaunchId,
        provider: VmProvider,
        region: &str,
        request_digest: &RequestDigest,
    ) -> Result<Reservation, StoreError> {
        let mut connection = self.connection.lock().map_err(|_| StoreError::Poisoned)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StoreError::from)?;
        let existing = load_from_connection(&transaction, launch_id.as_str())?;
        if let Some(existing) = existing {
            if existing.request_digest != request_digest.as_str()
                || existing.provider != provider
                || existing.region != region
            {
                return Err(StoreError::Conflict);
            }
            transaction.commit().map_err(StoreError::from)?;
            return Ok(Reservation::Existing(existing));
        }

        let active_count: u32 = transaction
            .query_row(
                "SELECT COUNT(*) FROM launches WHERE state <> 'absent'",
                [],
                |row| row.get(0),
            )
            .map_err(StoreError::from)?;
        if active_count >= self.managed_device_budget {
            return Err(StoreError::BudgetExceeded {
                budget: self.managed_device_budget,
            });
        }

        transaction
            .execute(
                "INSERT INTO launches
                 (launch_id, provider, region, request_digest, provider_resource_id,
                  tailscale_device_id, policy_applied, spot_instance_request_id, state)
                 VALUES (?1, ?2, ?3, ?4, NULL, NULL, ?5, NULL, 'reserved')",
                params![
                    launch_id.as_str(),
                    provider.as_str(),
                    region,
                    request_digest.as_str(),
                    i64::from(provider != VmProvider::DigitalOcean)
                ],
            )
            .map_err(StoreError::from)?;
        transaction.commit().map_err(StoreError::from)?;
        Ok(Reservation::New(LaunchRecord {
            launch_id: launch_id.as_str().to_owned(),
            provider,
            region: region.to_owned(),
            request_digest: request_digest.as_str().to_owned(),
            provider_resource_id: None,
            tailscale_device_id: None,
            policy_applied: provider != VmProvider::DigitalOcean,
            spot_instance_request_id: None,
            state: LaunchState::Reserved,
        }))
    }

    fn mark_submitted(&self, launch_id: &LaunchId) -> Result<(), StoreError> {
        let connection = self.connection.lock().map_err(|_| StoreError::Poisoned)?;
        let changed = connection
            .execute(
                "UPDATE launches SET state = 'submitted'
                 WHERE launch_id = ?1 AND state = 'reserved'",
                params![launch_id.as_str()],
            )
            .map_err(StoreError::from)?;
        if changed == 1 {
            return Ok(());
        }
        let Some(record) = load_from_connection(&connection, launch_id.as_str())? else {
            return Err(StoreError::Missing);
        };
        if matches!(record.state, LaunchState::Submitted | LaunchState::Accepted) {
            Ok(())
        } else {
            Err(StoreError::Conflict)
        }
    }

    fn record_provider_resource(
        &self,
        launch_id: &LaunchId,
        provider_resource_id: &ProviderResourceId,
    ) -> Result<(), StoreError> {
        let connection = self.connection.lock().map_err(|_| StoreError::Poisoned)?;
        let Some(record) = load_from_connection(&connection, launch_id.as_str())? else {
            return Err(StoreError::Missing);
        };
        if let Some(existing) = &record.provider_resource_id
            && existing != provider_resource_id
        {
            return Err(StoreError::Conflict);
        }
        connection
            .execute(
                "UPDATE launches SET provider_resource_id = ?1, state = 'accepted'
                 WHERE launch_id = ?2",
                params![provider_resource_id.as_str(), launch_id.as_str()],
            )
            .map_err(StoreError::from)?;
        Ok(())
    }

    fn mark_policy_applied(&self, launch_id: &LaunchId) -> Result<(), StoreError> {
        let connection = self.connection.lock().map_err(|_| StoreError::Poisoned)?;
        let changed = connection
            .execute(
                "UPDATE launches SET policy_applied = 1 WHERE launch_id = ?1",
                params![launch_id.as_str()],
            )
            .map_err(StoreError::from)?;
        if changed == 1 {
            Ok(())
        } else {
            Err(StoreError::Missing)
        }
    }

    fn release_reservation(&self, launch_id: &LaunchId) -> Result<(), StoreError> {
        let connection = self.connection.lock().map_err(|_| StoreError::Poisoned)?;
        let changed = connection
            .execute(
                "DELETE FROM launches WHERE launch_id = ?1 AND state = 'reserved'",
                params![launch_id.as_str()],
            )
            .map_err(StoreError::from)?;
        if changed == 1 {
            Ok(())
        } else {
            Err(StoreError::Conflict)
        }
    }

    fn reset_submission(&self, launch_id: &LaunchId) -> Result<(), StoreError> {
        let connection = self.connection.lock().map_err(|_| StoreError::Poisoned)?;
        let changed = connection
            .execute(
                "UPDATE launches SET state = 'reserved'
                 WHERE launch_id = ?1 AND state = 'submitted' AND provider_resource_id IS NULL",
                params![launch_id.as_str()],
            )
            .map_err(StoreError::from)?;
        if changed == 1 {
            Ok(())
        } else {
            Err(StoreError::Conflict)
        }
    }

    fn record_tailscale_device(
        &self,
        launch_id: &LaunchId,
        device_id: &str,
    ) -> Result<(), StoreError> {
        self.record_optional_identity(launch_id, device_id, IdentityColumn::TailscaleDevice)
    }

    fn record_spot_instance_request(
        &self,
        launch_id: &LaunchId,
        spot_instance_request_id: &str,
    ) -> Result<(), StoreError> {
        self.record_optional_identity(
            launch_id,
            spot_instance_request_id,
            IdentityColumn::SpotInstanceRequest,
        )
    }

    fn get(&self, launch_id: &LaunchId) -> Result<Option<LaunchRecord>, StoreError> {
        let connection = self.connection.lock().map_err(|_| StoreError::Poisoned)?;
        load_from_connection(&connection, launch_id.as_str())
    }

    fn get_by_provider_resource(
        &self,
        provider: VmProvider,
        provider_resource_id: &ProviderResourceId,
    ) -> Result<Option<LaunchRecord>, StoreError> {
        let connection = self.connection.lock().map_err(|_| StoreError::Poisoned)?;
        let mut statement = connection
            .prepare(
                "SELECT launch_id, provider, region, request_digest,
                        provider_resource_id, tailscale_device_id, policy_applied, state,
                        spot_instance_request_id
                 FROM launches
                 WHERE provider = ?1 AND provider_resource_id = ?2",
            )
            .map_err(StoreError::from)?;
        statement
            .query_row(
                params![provider.as_str(), provider_resource_id.as_str()],
                row_to_record,
            )
            .optional()
            .map_err(StoreError::from)
    }

    fn mark_absent(&self, launch_id: &LaunchId) -> Result<(), StoreError> {
        let connection = self.connection.lock().map_err(|_| StoreError::Poisoned)?;
        let changed = connection
            .execute(
                "UPDATE launches SET state = 'absent' WHERE launch_id = ?1",
                params![launch_id.as_str()],
            )
            .map_err(StoreError::from)?;
        if changed == 1 {
            Ok(())
        } else {
            Err(StoreError::Missing)
        }
    }

    fn active_launch_count(&self) -> Result<u32, StoreError> {
        let connection = self.connection.lock().map_err(|_| StoreError::Poisoned)?;
        connection
            .query_row(
                "SELECT COUNT(*) FROM launches WHERE state <> 'absent'",
                [],
                |row| row.get(0),
            )
            .map_err(StoreError::from)
    }

    fn managed_device_budget(&self) -> u32 {
        self.managed_device_budget
    }
}

enum IdentityColumn {
    TailscaleDevice,
    SpotInstanceRequest,
}

impl SqliteStateStore {
    fn record_optional_identity(
        &self,
        launch_id: &LaunchId,
        identity: &str,
        column: IdentityColumn,
    ) -> Result<(), StoreError> {
        if identity.is_empty() || identity.len() > 256 || identity.chars().any(char::is_control) {
            return Err(StoreError::InvalidIdentity);
        }
        let connection = self.connection.lock().map_err(|_| StoreError::Poisoned)?;
        let Some(record) = load_from_connection(&connection, launch_id.as_str())? else {
            return Err(StoreError::Missing);
        };
        let existing = match column {
            IdentityColumn::TailscaleDevice => record.tailscale_device_id.as_deref(),
            IdentityColumn::SpotInstanceRequest => record.spot_instance_request_id.as_deref(),
        };
        if let Some(existing) = existing
            && existing != identity
        {
            return Err(StoreError::Conflict);
        }
        let sql = match column {
            IdentityColumn::TailscaleDevice => {
                "UPDATE launches SET tailscale_device_id = ?1 WHERE launch_id = ?2"
            }
            IdentityColumn::SpotInstanceRequest => {
                "UPDATE launches SET spot_instance_request_id = ?1 WHERE launch_id = ?2"
            }
        };
        connection
            .execute(sql, params![identity, launch_id.as_str()])
            .map_err(StoreError::from)?;
        Ok(())
    }
}

fn initialize(connection: &Connection) -> Result<(), StoreError> {
    connection
        .execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS launches (
                 launch_id TEXT PRIMARY KEY NOT NULL,
                 provider TEXT NOT NULL,
                 region TEXT NOT NULL,
                 request_digest TEXT NOT NULL,
                 provider_resource_id TEXT UNIQUE,
                 tailscale_device_id TEXT UNIQUE,
                 policy_applied INTEGER NOT NULL DEFAULT 0,
                 spot_instance_request_id TEXT,
                 state TEXT NOT NULL CHECK (state IN ('reserved', 'submitted', 'accepted', 'absent'))
             );
             CREATE INDEX IF NOT EXISTS launches_provider_resource_idx
                 ON launches(provider, provider_resource_id);
             CREATE INDEX IF NOT EXISTS launches_state_idx ON launches(state);",
        )
        .map_err(StoreError::from)?;
    let has_policy_column = connection
        .prepare("PRAGMA table_info(launches)")
        .map_err(StoreError::from)?
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(StoreError::from)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(StoreError::from)?
        .iter()
        .any(|column| column == "policy_applied");
    if !has_policy_column {
        connection
            .execute(
                "ALTER TABLE launches ADD COLUMN policy_applied INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .map_err(StoreError::from)?;
    }
    let has_spot_request_column = connection
        .prepare("PRAGMA table_info(launches)")
        .map_err(StoreError::from)?
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(StoreError::from)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(StoreError::from)?
        .iter()
        .any(|column| column == "spot_instance_request_id");
    if !has_spot_request_column {
        connection
            .execute(
                "ALTER TABLE launches ADD COLUMN spot_instance_request_id TEXT",
                [],
            )
            .map_err(StoreError::from)?;
    }
    Ok(())
}

fn load_from_connection(
    connection: &Connection,
    launch_id: &str,
) -> Result<Option<LaunchRecord>, StoreError> {
    let mut statement = connection
        .prepare(
            "SELECT launch_id, provider, region, request_digest,
                    provider_resource_id, tailscale_device_id, policy_applied, state,
                    spot_instance_request_id
             FROM launches WHERE launch_id = ?1",
        )
        .map_err(StoreError::from)?;
    statement
        .query_row(params![launch_id], row_to_record)
        .optional()
        .map_err(StoreError::from)
}

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<LaunchRecord> {
    let provider = match row.get::<_, String>(1)?.as_str() {
        "aws_ec2" => VmProvider::AwsEc2,
        "digital_ocean" => VmProvider::DigitalOcean,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    let provider_resource_id = row
        .get::<_, Option<String>>(4)?
        .map(ProviderResourceId::new)
        .transpose()
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    Ok(LaunchRecord {
        launch_id: row.get(0)?,
        provider,
        region: row.get(2)?,
        request_digest: row.get(3)?,
        provider_resource_id,
        tailscale_device_id: row.get(5)?,
        policy_applied: row.get::<_, i64>(6)? != 0,
        state: LaunchState::parse(&row.get::<_, String>(7)?)
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        spot_instance_request_id: row.get(8)?,
    })
}

/// State-store failures that must stay distinct from provider failures.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Another request used the same launch id with different immutable content.
    #[error("launch identity conflicts with durable request state")]
    Conflict,
    /// The configured managed-device budget is exhausted.
    #[error("managed-device budget of {budget} is exhausted")]
    BudgetExceeded {
        /// Configured budget.
        budget: u32,
    },
    /// The requested launch or exact identity does not exist in local state.
    #[error("launch identity is not in durable state")]
    Missing,
    /// A durable identity is malformed.
    #[error("durable identity is invalid")]
    InvalidIdentity,
    /// The configured budget is zero.
    #[error("managed-device budget must be positive")]
    InvalidBudget,
    /// SQLite returned a malformed persisted value.
    #[error("durable state is corrupt")]
    Corrupt,
    /// The state mutex was poisoned.
    #[error("durable state lock is poisoned")]
    Poisoned,
    /// SQLite failed without exposing its raw diagnostic to callers.
    #[error("durable state database operation failed")]
    Sqlite(#[source] rusqlite::Error),
}

impl From<rusqlite::Error> for StoreError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    use super::{SqliteStateStore, StateStore, initialize};
    use crate::domain::{LaunchId, VmProvider};

    #[test]
    fn initialize_adds_the_spot_request_column_to_legacy_tables() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE launches (
                     launch_id TEXT PRIMARY KEY NOT NULL,
                     provider TEXT NOT NULL,
                     region TEXT NOT NULL,
                     request_digest TEXT NOT NULL,
                     provider_resource_id TEXT UNIQUE,
                     tailscale_device_id TEXT UNIQUE,
                     policy_applied INTEGER NOT NULL DEFAULT 0,
                     state TEXT NOT NULL
                 );",
            )
            .unwrap();
        initialize(&connection).unwrap();
        let columns = connection
            .prepare("PRAGMA table_info(launches)")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            columns
                .iter()
                .any(|column| column == "spot_instance_request_id")
        );
    }

    #[test]
    fn record_spot_instance_request_is_idempotent_and_conflicts_on_change() {
        let store = SqliteStateStore::in_memory(1).unwrap();
        let launch_id = LaunchId::new("01912345-6789-7abc-8def-0123456789ab").unwrap();
        store
            .reserve(
                &launch_id,
                VmProvider::AwsEc2,
                "us-east-1",
                &crate::domain::RequestDigest::from_bytes(b"digest"),
            )
            .unwrap();
        store
            .record_spot_instance_request(&launch_id, "sir-1")
            .unwrap();
        store
            .record_spot_instance_request(&launch_id, "sir-1")
            .unwrap();
        assert!(matches!(
            store.record_spot_instance_request(&launch_id, "sir-2"),
            Err(super::StoreError::Conflict)
        ));
    }
}
