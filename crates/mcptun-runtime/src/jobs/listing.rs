use super::*;

pub struct JobPage {
    pub jobs: Vec<JobListEntry>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ListStatus {
    #[default]
    All,
    Active,
    Failed,
    Finished,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobListEntry {
    pub name: String,
    pub cwd: Option<String>,
    pub elapsed_ms: u64,
    pub job_id: String,
    pub status: JobStatus,
    pub created_ms: u64,
    admit_seq: u64,
}

#[derive(Debug)]
pub(super) struct Listing {
    id: uuid::Uuid,
    filter: ListStatus,
    rows: Vec<JobListEntry>,
}

impl Listing {
    fn page(&self, start: usize, limit: usize) -> JobPage {
        let end = self.rows.len().min(start + limit);
        JobPage {
            jobs: self.rows[start..end].to_vec(),
            next_cursor: (end < self.rows.len()).then(|| format!("{}:{end}", self.id.simple())),
        }
    }
}

pub fn list(
    jobs: &JobRegistry,
    filter: ListStatus,
    limit: usize,
    cursor: Option<&str>,
) -> Result<JobPage, ToolError> {
    if !(1..=100).contains(&limit) {
        return Err(ToolError::InvalidInput("limit must be 1..=100".into()));
    }
    let mut table = jobs.table();
    if let Some(cursor) = cursor {
        let invalid = || {
            ToolError::InvalidInput("invalid or expired list cursor; repeat jobs.list without cursor and keep the same status filter".into())
        };
        let (key, index) = cursor.split_once(':').ok_or_else(invalid)?;
        let id = uuid::Uuid::parse_str(key).map_err(|_| invalid())?;
        let start = index.parse::<usize>().map_err(|_| invalid())?;
        let listing = table
            .listings
            .iter()
            .find(|l| l.id == id && l.filter == filter && start < l.rows.len())
            .ok_or_else(invalid)?;
        return Ok(listing.page(start, limit));
    }
    let now = now_ms();
    let mut rows = Vec::new();
    for job in table.jobs.values() {
        let job = job
            .lock()
            .map_err(|_| ToolError::Internal("job state poisoned".into()))?;
        let include = match filter {
            ListStatus::All => true,
            ListStatus::Active => !job.status.is_done(),
            ListStatus::Failed => job.status == JobStatus::Failed,
            ListStatus::Finished => job.status.is_done(),
        };
        if include {
            rows.push(JobListEntry {
                job_id: job.id.clone(),
                name: job.name.clone(),
                cwd: job.cwd.clone(),
                elapsed_ms: job
                    .finished_ms
                    .unwrap_or(now)
                    .saturating_sub(job.created_ms),
                status: job.status,
                created_ms: job.created_ms,
                admit_seq: job.admit_seq,
            });
        }
    }
    rows.sort_by(|a, b| {
        a.status.is_done().cmp(&b.status.is_done()).then_with(|| {
            (b.created_ms, b.admit_seq, &b.job_id).cmp(&(a.created_ms, a.admit_seq, &a.job_id))
        })
    });
    if rows.len() <= limit {
        return Ok(JobPage {
            jobs: rows,
            next_cursor: None,
        });
    }
    let listing = Listing {
        id: uuid::Uuid::new_v4(),
        filter,
        rows,
    };
    let page = listing.page(0, limit);
    table.listings.push_front(listing);
    table.listings.truncate(16);
    Ok(page)
}
