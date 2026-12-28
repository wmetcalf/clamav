// Adapted from Argon Matrix. See LICENSE-MIT.
//! Positive, order-independent joins over a single root job. Objects are
//! identified by the host, never by an untrusted file name.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Root,
    Container,
    Object,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Join {
    pub id: String,
    pub scope: Scope,
    pub left: String,
    pub right: String,
    #[serde(default)]
    pub group_by: Vec<String>,
    #[serde(default)]
    pub distinct_objects: bool,
}

/// A compact observation. Supply a canonical key on both sides of the join.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fact {
    pub object: u64,
    #[serde(default)]
    pub container: Option<u64>,
    pub kind: String,
    pub key: String,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Match {
    pub rule_id: String,
    pub scope_id: Option<u64>,
    pub group: Vec<String>,
    pub key: String,
    pub left: u64,
    pub right: u64,
}

#[derive(Debug)]
pub struct Plan {
    rules: Vec<Join>,
    by_kind: HashMap<String, Vec<(usize, usize)>>,
}

impl Plan {
    /// Compile once and reuse for any number of independent jobs.
    pub fn from_json(json: &str) -> Result<Self, String> {
        let rules: Vec<Join> =
            serde_json::from_value(crate::strict_json::parse(json).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        let mut ids = HashSet::new();
        let mut by_kind = HashMap::<_, Vec<_>>::new();
        if rules.is_empty() {
            return Err("empty join plan".into());
        }
        for (i, r) in rules.iter().enumerate() {
            if r.id.trim().is_empty()
                || !ids.insert(&r.id)
                || r.left.trim().is_empty()
                || r.right.trim().is_empty()
                || (matches!(r.scope, Scope::Object) && r.distinct_objects)
                || r.group_by.iter().any(|k| k.is_empty())
                || r.group_by.iter().collect::<HashSet<_>>().len() != r.group_by.len()
            {
                return Err(format!("invalid join at index {i}"));
            }
            for (side, kind) in [&r.left, &r.right].into_iter().enumerate() {
                by_kind.entry(kind.clone()).or_default().push((i, side));
            }
        }
        Ok(Self { rules, by_kind })
    }
    pub fn session(&self, limits: Limits) -> Session<'_> {
        Session {
            plan: self,
            limits,
            parents: HashMap::new(),
            buckets: BTreeMap::new(),
            complete: true,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub facts: usize,
    pub joins: usize,
    pub key_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            facts: 65536,
            joins: 131072,
            key_bytes: 8 * 1024 * 1024,
        }
    }
}

type Key = (usize, Option<u64>, Vec<String>, String);
/// One session per root. Drop after finish, including on scan errors.
pub struct Session<'a> {
    plan: &'a Plan,
    limits: Limits,
    parents: HashMap<u64, Option<u64>>,
    buckets: BTreeMap<Key, [Vec<u64>; 2]>,
    complete: bool,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Report {
    pub complete: bool,
    pub matches: Vec<Match>,
}

impl Session<'_> {
    /// On a limit or malformed identity, latch incomplete. Prior positives survive.
    pub fn observe(&mut self, f: &Fact) -> Result<(), &'static str> {
        if !self.complete {
            return Err("incomplete session");
        }
        let result = self.add(f);
        if result.is_err() {
            self.complete = false;
        }
        result
    }
    fn add(&mut self, f: &Fact) -> Result<(), &'static str> {
        self.limits.facts = self.limits.facts.checked_sub(1).ok_or("fact limit")?;
        if f.kind.is_empty() || f.key.is_empty() || f.container == Some(f.object) {
            return Err("invalid fact");
        }
        if self
            .parents
            .insert(f.object, f.container)
            .is_some_and(|v| v != f.container)
        {
            return Err("inconsistent parent");
        }
        let Some(routes) = self.plan.by_kind.get(&f.kind) else {
            return Ok(());
        };
        for &(ri, side) in routes {
            self.limits.joins = self.limits.joins.checked_sub(1).ok_or("join limit")?;
            let rule = &self.plan.rules[ri];
            let scope = match rule.scope {
                Scope::Root => None,
                Scope::Object => Some(f.object),
                Scope::Container => {
                    if f.container.is_none() {
                        continue;
                    }
                    f.container
                }
            };
            if rule.group_by.iter().any(|k| !f.fields.contains_key(k)) {
                continue;
            }
            for len in std::iter::once(f.key.len()).chain(
                rule.group_by
                    .iter()
                    .map(|k| f.fields[k].len().saturating_add(1)),
            ) {
                self.limits.key_bytes =
                    self.limits.key_bytes.checked_sub(len).ok_or("key budget")?;
            }
            let group = rule.group_by.iter().map(|k| f.fields[k].clone()).collect();
            let ids = &mut self
                .buckets
                .entry((ri, scope, group, f.key.clone()))
                .or_default()[side];
            // Two smallest distinct IDs suffice to witness any distinct pair.
            if !ids.contains(&f.object) {
                ids.push(f.object);
                ids.sort_unstable();
                ids.truncate(2);
            }
        }
        Ok(())
    }
    pub fn finish(self, source_complete: bool) -> Report {
        let mut matches = Vec::new();
        for ((i, scope_id, group, key), [a, b]) in self.buckets {
            let rule = &self.plan.rules[i];
            if let Some((left, right)) = a
                .iter()
                .flat_map(|&x| b.iter().map(move |&y| (x, y)))
                .find(|(x, y)| !rule.distinct_objects || x != y)
            {
                matches.push(Match {
                    rule_id: rule.id.clone(),
                    scope_id,
                    group,
                    key,
                    left,
                    right,
                });
            }
        }
        Report {
            complete: self.complete && source_complete,
            matches,
        }
    }
}
