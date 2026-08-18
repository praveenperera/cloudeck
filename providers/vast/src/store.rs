//! Durable launch state that fences every Vast.ai instance creation.

use std::{path::Path, str::FromStr as _, sync::Mutex};

use cloudeck_core::{LaunchId, Sha256Digest};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use thiserror::Error;

use crate::api::InstanceId;

/// Durable state for one CloudDeck launch on Vast.ai.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchRecord {
    /// Stable launch UUID.
    pub launch_id: String,
    /// Full digest of the exact ensure request.
    pub request_digest: String,
    /// Durable submission state.
    pub state: LaunchState,
    /// Accepted Vast.ai instance identity, when known.
    pub instance_id: Option<InstanceId>,
    /// Deterministic label the adapter recovers by.
    pub label: String,
    /// Time the creation fence was raised.
    pub submitted_at: Option<i64>,
    /// Time the instance identity was accepted.
    pub accepted_at: Option<i64>,
    /// Time after which the reaper destroys anything this launch owns.
    pub deadline_at: i64,
    /// Time the reaper proved the expired launch absent
    pub reaped_at: Option<i64>,
}

/// Durable state used to fence provider submissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchState {
    /// Reserved locally before any Vast.ai call.
    Reserved,
    /// A creation was fenced and may have crossed the acceptance boundary.
    Submitted,
    /// An exact instance identity was accepted.
    Accepted,
    /// The exact instance was proved absent.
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

    fn as_str(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::Submitted => "submitted",
            Self::Accepted => "accepted",
            Self::Absent => "absent",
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

/// One launch whose enforced lifetime has passed.
///
/// A submitted launch has no accepted identity, so the reaper falls back to the
/// exact label to find whatever the uncertain creation may have left running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiredLaunch {
    /// Stable launch identity.
    pub launch_id: LaunchId,
    /// Accepted instance identity, when one was recorded.
    pub instance_id: Option<InstanceId>,
    /// Deterministic label of the launch.
    pub label: String,
}

/// Durable state-store boundary used by the adapter.
pub trait StateStore: Send + Sync {
    /// Reserves a launch or returns the exact existing record.
    ///
    /// The enforced deadline is fixed here, before any provider call, so a
    /// launch that never reaches an accepted identity still expires.
    fn reserve(
        &self,
        launch_id: &LaunchId,
        request_digest: &Sha256Digest,
        label: &str,
        now: i64,
        timeout_seconds: u32,
    ) -> Result<Reservation, StoreError>;

    /// Raises the creation fence for one reserved launch.
    ///
    /// This is strict: a launch that is already submitted cannot be submitted
    /// again, so two processes sharing one state file cannot both create.
    fn mark_submitted(&self, launch_id: &LaunchId, now: i64) -> Result<(), StoreError>;

    /// Returns a launch that never crossed the acceptance boundary to reserved.
    fn reset_submission(&self, launch_id: &LaunchId) -> Result<(), StoreError>;

    /// Records one accepted instance identity.
    fn record_instance(
        &self,
        launch_id: &LaunchId,
        instance_id: InstanceId,
        accepted_at: i64,
    ) -> Result<(), StoreError>;

    /// Returns a launch by its stable id.
    fn get(&self, launch_id: &LaunchId) -> Result<Option<LaunchRecord>, StoreError>;

    /// Commits proved absence for one exact launch.
    fn mark_absent(&self, launch_id: &LaunchId) -> Result<(), StoreError>;

    /// Returns at most `limit` unreaped launches past their enforced deadline.
    fn expired(&self, now: i64, limit: u32) -> Result<Vec<ExpiredLaunch>, StoreError>;

    /// Records that the reaper proved one expired launch absent
    fn mark_reaped(&self, launch_id: &LaunchId, now: i64) -> Result<(), StoreError>;
}

/// SQLite-backed durable state store.
///
/// No secret value is ever written to this database.
pub struct SqliteStateStore {
    connection: Mutex<Connection>,
}

impl SqliteStateStore {
    /// Opens or creates the state database and applies its schema.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let connection = Connection::open(path).map_err(StoreError::from)?;
        initialize(&connection)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    /// Creates an isolated in-memory state store for tests or embedding.
    pub fn in_memory() -> Result<Self, StoreError> {
        let connection = Connection::open_in_memory().map_err(StoreError::from)?;
        initialize(&connection)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }
}

impl StateStore for SqliteStateStore {
    fn reserve(
        &self,
        launch_id: &LaunchId,
        request_digest: &Sha256Digest,
        label: &str,
        now: i64,
        timeout_seconds: u32,
    ) -> Result<Reservation, StoreError> {
        let mut connection = self.connection.lock().map_err(|_| StoreError::Poisoned)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StoreError::from)?;
        if let Some(existing) = load(&transaction, launch_id.as_str())? {
            if existing.request_digest != request_digest.as_str() || existing.label != label {
                return Err(StoreError::Conflict);
            }
            transaction.commit().map_err(StoreError::from)?;
            return Ok(Reservation::Existing(existing));
        }
        // the deadline never moves after this point, so replaying a launch
        // cannot extend the lifetime the profile asked for
        let deadline_at = now.saturating_add(i64::from(timeout_seconds));
        transaction
            .execute(
                "INSERT INTO launches
                     (launch_id, request_digest, state, instance_id, label,
                      submitted_at, accepted_at, deadline_at, reaped_at)
                 VALUES (?1, ?2, 'reserved', NULL, ?3, NULL, NULL, ?4, NULL)",
                params![
                    launch_id.as_str(),
                    request_digest.as_str(),
                    label,
                    deadline_at
                ],
            )
            .map_err(StoreError::from)?;
        transaction.commit().map_err(StoreError::from)?;
        Ok(Reservation::New(LaunchRecord {
            launch_id: launch_id.as_str().to_owned(),
            request_digest: request_digest.as_str().to_owned(),
            state: LaunchState::Reserved,
            instance_id: None,
            label: label.to_owned(),
            submitted_at: None,
            accepted_at: None,
            deadline_at,
            reaped_at: None,
        }))
    }

    fn mark_submitted(&self, launch_id: &LaunchId, now: i64) -> Result<(), StoreError> {
        let connection = self.connection.lock().map_err(|_| StoreError::Poisoned)?;
        let changed = connection
            .execute(
                "UPDATE launches SET state = 'submitted', submitted_at = ?1
                 WHERE launch_id = ?2 AND state = 'reserved'",
                params![now, launch_id.as_str()],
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
        // the reset is also reached before the fence is raised, when an offer
        // search returns nothing, so an already reserved launch is not an error
        let changed = connection
            .execute(
                "UPDATE launches SET state = 'reserved', submitted_at = NULL
                 WHERE launch_id = ?1
                   AND state IN ('reserved', 'submitted')
                   AND instance_id IS NULL",
                params![launch_id.as_str()],
            )
            .map_err(StoreError::from)?;
        if changed == 1 {
            Ok(())
        } else {
            Err(StoreError::Conflict)
        }
    }

    fn record_instance(
        &self,
        launch_id: &LaunchId,
        instance_id: InstanceId,
        accepted_at: i64,
    ) -> Result<(), StoreError> {
        let connection = self.connection.lock().map_err(|_| StoreError::Poisoned)?;
        let Some(record) = load(&connection, launch_id.as_str())? else {
            return Err(StoreError::Missing);
        };
        if let Some(existing) = record.instance_id
            && existing != instance_id
        {
            return Err(StoreError::Conflict);
        }
        // only a fenced launch may acquire an identity
        if !matches!(record.state, LaunchState::Submitted | LaunchState::Accepted) {
            return Err(StoreError::Conflict);
        }
        connection
            .execute(
                "UPDATE launches
                 SET instance_id = ?1, state = 'accepted', accepted_at = ?2
                 WHERE launch_id = ?3",
                params![
                    instance_as_i64(instance_id)?,
                    accepted_at,
                    launch_id.as_str()
                ],
            )
            .map_err(StoreError::from)?;
        Ok(())
    }

    fn get(&self, launch_id: &LaunchId) -> Result<Option<LaunchRecord>, StoreError> {
        let connection = self.connection.lock().map_err(|_| StoreError::Poisoned)?;
        load(&connection, launch_id.as_str())
    }

    fn mark_absent(&self, launch_id: &LaunchId) -> Result<(), StoreError> {
        let connection = self.connection.lock().map_err(|_| StoreError::Poisoned)?;
        let changed = connection
            .execute(
                "UPDATE launches SET state = ?1 WHERE launch_id = ?2",
                params![LaunchState::Absent.as_str(), launch_id.as_str()],
            )
            .map_err(StoreError::from)?;
        if changed == 1 {
            Ok(())
        } else {
            Err(StoreError::Missing)
        }
    }

    fn expired(&self, now: i64, limit: u32) -> Result<Vec<ExpiredLaunch>, StoreError> {
        let connection = self.connection.lock().map_err(|_| StoreError::Poisoned)?;
        let mut statement = connection
            .prepare(
                "SELECT launch_id, instance_id, label FROM launches
                 WHERE state IN ('submitted', 'accepted')
                   AND reaped_at IS NULL
                   AND deadline_at <= ?1
                 ORDER BY deadline_at ASC
                 LIMIT ?2",
            )
            .map_err(StoreError::from)?;
        let rows = statement
            .query_map(params![now, limit], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(StoreError::from)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)?;
        rows.into_iter()
            .map(|(launch_id, instance_id, label)| {
                Ok(ExpiredLaunch {
                    launch_id: LaunchId::from_str(&launch_id).map_err(|_| StoreError::Corrupt)?,
                    instance_id: instance_id
                        .map(|value| u64::try_from(value).map(InstanceId::new))
                        .transpose()
                        .map_err(|_| StoreError::Corrupt)?,
                    label,
                })
            })
            .collect()
    }

    fn mark_reaped(&self, launch_id: &LaunchId, now: i64) -> Result<(), StoreError> {
        let connection = self.connection.lock().map_err(|_| StoreError::Poisoned)?;
        let changed = connection
            .execute(
                "UPDATE launches SET reaped_at = ?1 WHERE launch_id = ?2 AND reaped_at IS NULL",
                params![now, launch_id.as_str()],
            )
            .map_err(StoreError::from)?;
        if changed == 1 {
            Ok(())
        } else {
            Err(StoreError::Conflict)
        }
    }
}

fn instance_as_i64(instance_id: InstanceId) -> Result<i64, StoreError> {
    i64::try_from(instance_id.get()).map_err(|_| StoreError::InvalidIdentity)
}

fn initialize(connection: &Connection) -> Result<(), StoreError> {
    connection
        .execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS launches (
                 launch_id TEXT PRIMARY KEY NOT NULL,
                 request_digest TEXT NOT NULL,
                 state TEXT NOT NULL
                     CHECK (state IN ('reserved', 'submitted', 'accepted', 'absent')),
                 instance_id INTEGER UNIQUE,
                 label TEXT NOT NULL UNIQUE,
                 submitted_at INTEGER,
                 accepted_at INTEGER,
                 deadline_at INTEGER NOT NULL,
                 reaped_at INTEGER
             );
             CREATE INDEX IF NOT EXISTS launches_deadline_idx
                 ON launches(state, deadline_at);",
        )
        .map_err(StoreError::from)
}

fn load(connection: &Connection, launch_id: &str) -> Result<Option<LaunchRecord>, StoreError> {
    let mut statement = connection
        .prepare(
            "SELECT launch_id, request_digest, state, instance_id, label,
                    submitted_at, accepted_at, deadline_at, reaped_at
             FROM launches WHERE launch_id = ?1",
        )
        .map_err(StoreError::from)?;
    statement
        .query_row(params![launch_id], row_to_record)
        .optional()
        .map_err(StoreError::from)
}

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<LaunchRecord> {
    let instance_id = row
        .get::<_, Option<i64>>(3)?
        .map(|value| u64::try_from(value).map(InstanceId::new))
        .transpose()
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    Ok(LaunchRecord {
        launch_id: row.get(0)?,
        request_digest: row.get(1)?,
        state: LaunchState::parse(&row.get::<_, String>(2)?)
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        instance_id,
        label: row.get(4)?,
        submitted_at: row.get(5)?,
        accepted_at: row.get(6)?,
        deadline_at: row.get(7)?,
        reaped_at: row.get(8)?,
    })
}

/// State-store failures that must stay distinct from provider failures.
#[derive(Debug, Error)]
pub enum StoreError {
    /// A launch identity was reused with different immutable content, or a
    /// durable state transition was not the one the caller expected.
    #[error("launch identity conflicts with durable request state")]
    Conflict,
    /// The requested launch does not exist in local state.
    #[error("launch identity is not in durable state")]
    Missing,
    /// A durable identity is out of range.
    #[error("durable identity is invalid")]
    InvalidIdentity,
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
    use std::str::FromStr as _;

    use cloudeck_core::{LaunchId, Sha256Digest};

    use super::{
        ExpiredLaunch, InstanceId, LaunchState, Reservation, SqliteStateStore, StateStore,
        StoreError,
    };

    const LAUNCH: &str = "01912345-6789-7abc-8def-0123456789ab";
    const OTHER_LAUNCH: &str = "01912345-6789-7abc-8def-0123456789ae";

    fn digest(byte: u8) -> Sha256Digest {
        Sha256Digest::from_bytes([byte; 32])
    }

    fn store_with_reservation() -> (SqliteStateStore, LaunchId) {
        let store = SqliteStateStore::in_memory().unwrap();
        let launch_id = LaunchId::from_str(LAUNCH).unwrap();
        store
            .reserve(&launch_id, &digest(1), "cloudeck-a", 100, 60)
            .unwrap();
        (store, launch_id)
    }

    #[test]
    fn reserving_the_same_launch_with_different_content_conflicts() {
        let (store, launch_id) = store_with_reservation();
        assert!(matches!(
            store
                .reserve(&launch_id, &digest(1), "cloudeck-a", 900, 60)
                .unwrap(),
            Reservation::Existing(_)
        ));
        assert!(matches!(
            store.reserve(&launch_id, &digest(2), "cloudeck-a", 100, 60),
            Err(StoreError::Conflict)
        ));
    }

    #[test]
    fn the_deadline_is_fixed_at_reservation_and_a_replay_cannot_extend_it() {
        let (store, launch_id) = store_with_reservation();

        store
            .reserve(&launch_id, &digest(1), "cloudeck-a", 10_000, 60)
            .unwrap();

        assert_eq!(store.get(&launch_id).unwrap().unwrap().deadline_at, 160);
    }

    #[test]
    fn marking_submitted_twice_conflicts_so_two_processes_cannot_both_create() {
        let (store, launch_id) = store_with_reservation();

        store.mark_submitted(&launch_id, 120).unwrap();

        assert!(matches!(
            store.mark_submitted(&launch_id, 121),
            Err(StoreError::Conflict)
        ));
        assert_eq!(
            store.get(&launch_id).unwrap().unwrap().submitted_at,
            Some(120)
        );
    }

    #[test]
    fn resetting_a_submission_clears_the_fence_timestamp() {
        let (store, launch_id) = store_with_reservation();
        store.reset_submission(&launch_id).unwrap();
        store.mark_submitted(&launch_id, 120).unwrap();

        store.reset_submission(&launch_id).unwrap();

        let record = store.get(&launch_id).unwrap().unwrap();
        assert_eq!(record.state, LaunchState::Reserved);
        assert_eq!(record.submitted_at, None);
    }

    #[test]
    fn an_accepted_instance_cannot_be_replaced_or_reset() {
        let (store, launch_id) = store_with_reservation();
        store.mark_submitted(&launch_id, 100).unwrap();
        store
            .record_instance(&launch_id, InstanceId::new(7), 100)
            .unwrap();
        store
            .record_instance(&launch_id, InstanceId::new(7), 100)
            .unwrap();

        assert!(matches!(
            store.record_instance(&launch_id, InstanceId::new(8), 100),
            Err(StoreError::Conflict)
        ));
        assert!(matches!(
            store.reset_submission(&launch_id),
            Err(StoreError::Conflict)
        ));
    }

    #[test]
    fn an_unfenced_launch_cannot_acquire_an_instance_identity() {
        let (store, launch_id) = store_with_reservation();

        assert!(matches!(
            store.record_instance(&launch_id, InstanceId::new(7), 100),
            Err(StoreError::Conflict)
        ));
    }

    #[test]
    fn expiry_covers_submitted_launches_that_never_recorded_an_instance() {
        let (store, launch_id) = store_with_reservation();
        store.mark_submitted(&launch_id, 100).unwrap();

        assert!(store.expired(159, 16).unwrap().is_empty());
        assert_eq!(
            store.expired(160, 16).unwrap(),
            vec![ExpiredLaunch {
                launch_id: launch_id.clone(),
                instance_id: None,
                label: "cloudeck-a".to_owned(),
            }]
        );

        store.mark_reaped(&launch_id, 161).unwrap();

        assert!(store.expired(500, 16).unwrap().is_empty());
        assert!(matches!(
            store.mark_reaped(&launch_id, 162),
            Err(StoreError::Conflict)
        ));
    }

    #[test]
    fn expiry_is_bounded_by_the_requested_limit() {
        let (store, launch_id) = store_with_reservation();
        let other = LaunchId::from_str(OTHER_LAUNCH).unwrap();
        store.mark_submitted(&launch_id, 100).unwrap();
        store
            .reserve(&other, &digest(2), "cloudeck-b", 100, 60)
            .unwrap();
        store.mark_submitted(&other, 100).unwrap();

        assert_eq!(store.expired(1_000, 1).unwrap().len(), 1);
        assert_eq!(store.expired(1_000, 16).unwrap().len(), 2);
    }

    #[test]
    fn a_launch_proved_absent_is_never_reaped() {
        let (store, launch_id) = store_with_reservation();
        store.mark_submitted(&launch_id, 100).unwrap();
        store
            .record_instance(&launch_id, InstanceId::new(7), 100)
            .unwrap();

        store.mark_absent(&launch_id).unwrap();

        assert!(store.expired(1_000, 16).unwrap().is_empty());
    }
}
