//! In-process job manager for analysis tasks.
//!
//! - Concurrency is bounded by a semaphore; extra jobs stay `Queued`.
//! - Each job has a [`CancellationToken`] and a timeout.
//! - Results are NOT stored here: each tool persists its own output (e.g. `analysis_jobs`).
//! - Requires a Tokio runtime when `submit` is called.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::{KatiaError, KatiaResult};

/// Identifier of a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct JobId(pub Uuid);

/// Lifecycle state of a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Running,
    Done,
    Failed,
    Cancelled,
}

/// Read-only copy of a job's state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobSnapshot {
    pub id: JobId,
    pub tool: String,
    pub status: JobStatus,
    pub created_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    /// Stable error code (see [`KatiaError::code`]). Never contains sensitive detail.
    pub error_code: Option<String>,
}

struct JobEntry {
    snapshot: JobSnapshot,
    token: CancellationToken,
}

/// Bounded, cancellable job runner.
#[derive(Clone)]
pub struct JobManager {
    jobs: Arc<Mutex<HashMap<JobId, JobEntry>>>,
    permits: Arc<Semaphore>,
}

impl JobManager {
    /// Creates a manager that runs at most `max_concurrent` jobs at once (minimum 1).
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            jobs: Arc::new(Mutex::new(HashMap::new())),
            permits: Arc::new(Semaphore::new(max_concurrent.max(1))),
        }
    }

    /// Submits work. `work` receives the cancellation token and must honour it.
    /// The job fails with `Timeout` if it exceeds `timeout`.
    pub fn submit<F, Fut>(&self, tool: impl Into<String>, timeout: Duration, work: F) -> JobId
    where
        F: FnOnce(CancellationToken) -> Fut + Send + 'static,
        Fut: Future<Output = KatiaResult<()>> + Send + 'static,
    {
        let id = JobId(Uuid::new_v4());
        let token = CancellationToken::new();
        self.lock().insert(
            id,
            JobEntry {
                snapshot: JobSnapshot {
                    id,
                    tool: tool.into(),
                    status: JobStatus::Queued,
                    created_at: Utc::now(),
                    finished_at: None,
                    error_code: None,
                },
                token: token.clone(),
            },
        );

        let jobs = Arc::clone(&self.jobs);
        let permits = Arc::clone(&self.permits);
        tokio::spawn(async move {
            let permit = tokio::select! {
                _ = token.cancelled() => None,
                permit = permits.acquire_owned() => permit.ok(),
            };
            let Some(_permit) = permit else {
                finish(&jobs, id, Err(KatiaError::Cancelled));
                return;
            };
            set_status(&jobs, id, JobStatus::Running);
            let outcome = tokio::select! {
                _ = token.cancelled() => Err(KatiaError::Cancelled),
                result = with_timeout(timeout, work(token.clone())) => result,
            };
            finish(&jobs, id, outcome);
        });
        id
    }

    /// Requests cancellation. Returns false if the job is unknown or already finished.
    pub fn cancel(&self, id: JobId) -> bool {
        let guard = self.lock();
        match guard.get(&id) {
            Some(entry) if !is_terminal(entry.snapshot.status) => {
                entry.token.cancel();
                true
            }
            _ => false,
        }
    }

    /// Snapshot of one job.
    pub fn get(&self, id: JobId) -> Option<JobSnapshot> {
        self.lock().get(&id).map(|entry| entry.snapshot.clone())
    }

    /// Snapshots of all jobs, newest first.
    pub fn list(&self) -> Vec<JobSnapshot> {
        let mut jobs: Vec<JobSnapshot> = self
            .lock()
            .values()
            .map(|entry| entry.snapshot.clone())
            .collect();
        jobs.sort_by_key(|job| std::cmp::Reverse(job.created_at));
        jobs
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<JobId, JobEntry>> {
        // A poisoned lock only means another thread panicked while holding it; the map is still usable.
        self.jobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Runs `future` with a time budget, mapping elapsed time to [`KatiaError::Timeout`].
pub async fn with_timeout<T, Fut>(duration: Duration, future: Fut) -> KatiaResult<T>
where
    Fut: Future<Output = KatiaResult<T>>,
{
    match tokio::time::timeout(duration, future).await {
        Ok(result) => result,
        Err(_) => Err(KatiaError::Timeout {
            millis: u64::try_from(duration.as_millis()).unwrap_or(u64::MAX),
        }),
    }
}

fn is_terminal(status: JobStatus) -> bool {
    matches!(
        status,
        JobStatus::Done | JobStatus::Failed | JobStatus::Cancelled
    )
}

fn set_status(jobs: &Mutex<HashMap<JobId, JobEntry>>, id: JobId, status: JobStatus) {
    let mut guard = jobs.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(entry) = guard.get_mut(&id) {
        entry.snapshot.status = status;
    }
}

fn finish(jobs: &Mutex<HashMap<JobId, JobEntry>>, id: JobId, outcome: KatiaResult<()>) {
    let mut guard = jobs.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(entry) = guard.get_mut(&id) {
        entry.snapshot.finished_at = Some(Utc::now());
        match outcome {
            Ok(()) => entry.snapshot.status = JobStatus::Done,
            Err(KatiaError::Cancelled) => {
                entry.snapshot.status = JobStatus::Cancelled;
                entry.snapshot.error_code = Some(KatiaError::Cancelled.code().to_string());
            }
            Err(error) => {
                entry.snapshot.status = JobStatus::Failed;
                entry.snapshot.error_code = Some(error.code().to_string());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn wait_terminal(manager: &JobManager, id: JobId) -> JobSnapshot {
        for _ in 0..500 {
            if let Some(snapshot) = manager.get(id).filter(|s| is_terminal(s.status)) {
                return snapshot;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        manager.get(id).expect("job exists")
    }

    #[tokio::test]
    async fn successful_job_is_done() {
        let manager = JobManager::new(2);
        let id = manager.submit("test", Duration::from_secs(5), |_| async { Ok(()) });
        assert_eq!(wait_terminal(&manager, id).await.status, JobStatus::Done);
    }

    #[tokio::test]
    async fn timeout_fails_job() {
        let manager = JobManager::new(1);
        let id = manager.submit("slow", Duration::from_millis(20), |_| async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(())
        });
        let snapshot = wait_terminal(&manager, id).await;
        assert_eq!(snapshot.status, JobStatus::Failed);
        assert_eq!(snapshot.error_code.as_deref(), Some("timeout"));
    }

    #[tokio::test]
    async fn cancellation_stops_running_job() {
        let manager = JobManager::new(1);
        let id = manager.submit("long", Duration::from_secs(30), |token| async move {
            token.cancelled().await;
            Err(KatiaError::Cancelled)
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(manager.cancel(id));
        assert_eq!(
            wait_terminal(&manager, id).await.status,
            JobStatus::Cancelled
        );
        assert!(!manager.cancel(id));
    }
}
