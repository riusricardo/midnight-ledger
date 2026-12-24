// This file is part of midnight-ledger.
// Copyright (C) Midnight Foundation
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (the "License");
// You may not use this file except in compliance with the License.
// You may obtain a copy of the License at
// http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! `--job-capacity`: how many requests may wait for a worker; one more is
//! answered 429.

use std::fmt;
use std::str::FromStr;

use tracing::info;

/// Upstream's capacity: the default of builds without `gpu`, and the least
/// `auto` chooses, whatever the machine.
const UPSTREAM_JOB_CAPACITY: usize = 10;

/// Requests `auto` lets wait per worker. The queue drains at the workers'
/// pace, so a queue sized by them bounds how many proofs' time a request waits
/// before a worker takes it, on any machine. A policy, not a measurement.
const AUTO_WAITING_PER_WORKER: usize = 8;

/// Default capacity. Clients send a transaction's proofs together and several
/// clients do so at once, so GPU builds, whose worker count follows the
/// machine, size the queue from the workers; builds without `gpu` keep
/// upstream's.
#[cfg(feature = "gpu")]
pub(crate) const DEFAULT_JOB_CAPACITY: JobCapacity = JobCapacity::Auto;
#[cfg(not(feature = "gpu"))]
pub(crate) const DEFAULT_JOB_CAPACITY: JobCapacity = JobCapacity::Count(UPSTREAM_JOB_CAPACITY);

/// `--job-capacity`: a count (0: no limit, as upstream), or `auto` for
/// [`AUTO_WAITING_PER_WORKER`] per worker and at least
/// [`UPSTREAM_JOB_CAPACITY`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JobCapacity {
    Auto,
    Count(usize),
}

impl JobCapacity {
    /// The capacity for `num_workers` workers. `auto` never answers 0 (no
    /// limit) and never less than upstream's capacity.
    fn resolve(self, num_workers: usize) -> usize {
        match self {
            Self::Count(n) => n,
            Self::Auto => num_workers
                .saturating_mul(AUTO_WAITING_PER_WORKER)
                .max(UPSTREAM_JOB_CAPACITY),
        }
    }

    /// The capacity of a server with `num_workers` workers, logged with how it
    /// was chosen.
    pub(crate) fn for_workers(self, num_workers: usize) -> usize {
        let capacity = self.resolve(num_workers);
        match self {
            Self::Auto => info!(
                "Job capacity: {capacity} waiting requests (auto: \
                 {AUTO_WAITING_PER_WORKER} per worker, at least {UPSTREAM_JOB_CAPACITY})"
            ),
            Self::Count(0) => info!("Job capacity: no limit"),
            Self::Count(_) => info!("Job capacity: {capacity} waiting requests"),
        }
        capacity
    }
}

impl FromStr for JobCapacity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.eq_ignore_ascii_case("auto") {
            return Ok(Self::Auto);
        }
        s.parse()
            .map(Self::Count)
            .map_err(|_| format!("expected a number or `auto`, got `{s}`"))
    }
}

impl fmt::Display for JobCapacity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Count(n) => write!(f, "{n}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Args;
    use clap::Parser;

    #[test]
    fn auto_follows_the_workers_and_never_goes_below_upstreams_capacity() {
        assert_eq!(JobCapacity::Auto.resolve(8), 8 * AUTO_WAITING_PER_WORKER);
        assert_eq!(JobCapacity::Auto.resolve(64), 64 * AUTO_WAITING_PER_WORKER);
        // Few workers, none, or a count that cannot be multiplied: still a
        // limit, and at least upstream's.
        assert_eq!(JobCapacity::Auto.resolve(1), UPSTREAM_JOB_CAPACITY);
        assert_eq!(JobCapacity::Auto.resolve(0), UPSTREAM_JOB_CAPACITY);
        assert_eq!(JobCapacity::Auto.resolve(usize::MAX), usize::MAX);
        for workers in 0..=256 {
            let capacity = JobCapacity::Auto.resolve(workers);
            assert!(
                capacity >= UPSTREAM_JOB_CAPACITY && capacity >= workers,
                "{workers}"
            );
        }
    }

    #[test]
    fn an_explicit_capacity_is_used_as_given() {
        assert_eq!(JobCapacity::Count(3).resolve(8), 3);
        assert_eq!(JobCapacity::Count(500).resolve(2), 500);
        // Upstream's "no limit".
        assert_eq!(JobCapacity::Count(0).resolve(8), 0);
    }

    #[test]
    fn job_capacity_parses_a_count_or_auto() {
        assert_eq!("auto".parse(), Ok(JobCapacity::Auto));
        assert_eq!("Auto".parse(), Ok(JobCapacity::Auto));
        assert_eq!("0".parse(), Ok(JobCapacity::Count(0)));
        assert_eq!("64".parse(), Ok(JobCapacity::Count(64)));
        assert!("".parse::<JobCapacity>().is_err());
        assert!("-1".parse::<JobCapacity>().is_err());
        assert!("many".parse::<JobCapacity>().is_err());
        for value in [JobCapacity::Auto, JobCapacity::Count(6)] {
            assert_eq!(value.to_string().parse(), Ok(value), "{value} round-trips");
        }
    }

    #[test]
    fn the_command_line_takes_auto_or_a_count_and_defaults_by_build() {
        let parse = |args: &[&str]| Args::try_parse_from(args).map(|a| a.job_capacity);
        assert_eq!(
            parse(&["server", "--job-capacity", "auto"]).unwrap(),
            JobCapacity::Auto
        );
        assert_eq!(
            parse(&["server", "--job-capacity", "25"]).unwrap(),
            JobCapacity::Count(25)
        );
        assert!(parse(&["server", "--job-capacity", "many"]).is_err());
        // The option's help states the rule `auto` applies.
        let command = <Args as clap::CommandFactory>::command();
        let help = command
            .get_arguments()
            .find(|argument| argument.get_id() == "job_capacity")
            .and_then(|argument| argument.get_help())
            .expect("the option has a help text")
            .to_string();
        let rule = format!(
            "`auto` for {AUTO_WAITING_PER_WORKER} per worker and at least {UPSTREAM_JOB_CAPACITY}"
        );
        assert!(help.contains(&rule), "{help:?} lacks {rule:?}");
        if std::env::var_os("MIDNIGHT_PROOF_SERVER_JOB_CAPACITY").is_none() {
            let expected = if cfg!(feature = "gpu") {
                JobCapacity::Auto
            } else {
                JobCapacity::Count(UPSTREAM_JOB_CAPACITY)
            };
            assert_eq!(parse(&["server"]).unwrap(), expected);
        }
    }
}
