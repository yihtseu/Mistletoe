//! General activity records and authorization, independent of game orchestration.
use super::files::FileStore;
use crate::MAX_RECORDS;
use protocol::{Error, Result};
use serde::{Deserialize, Serialize};
use state::Context;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Window {
    pub opens_ms: u64,
    pub closes_ms: u64,
    pub starts_ms: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Draft,
    Review,
    Approved,
    Open,
    Done,
    Cancelled,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Event {
    pub title: String,
    pub brief_hash: String,
    pub organizer: String,
    pub creator: String,
    pub co_organizers: BTreeSet<String>,
    pub window: Window,
    pub phase: Phase,
    pub epoch: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Task {
    pub event: String,
    pub title: String,
    pub assignee: Option<String>,
    pub done: bool,
    pub due_ms: Option<u64>,
}
pub fn text(s: &str, max: usize) -> Result<()> {
    if s.trim().is_empty() || s.len() > max || s.chars().any(char::is_control) {
        Err(Error::Denied)
    } else {
        Ok(())
    }
}
pub fn club_manager(ctx: &Context<'_>, club: &str) -> bool {
    ctx.core.admins.contains(ctx.actor)
        || ctx.member().is_ok_and(|(_, m)| {
            m.club == club
                && ["president", "admin", "manager"]
                    .iter()
                    .any(|role| m.roles.contains(*role))
        })
}
pub fn manage(event: &Event, ctx: &Context<'_>) -> bool {
    club_manager(ctx, &event.organizer)
}
pub fn active(event: &Event) -> Result<()> {
    if matches!(event.phase, Phase::Done | Phase::Cancelled) {
        Err(Error::Denied)
    } else {
        Ok(())
    }
}

/// A borrowed view of general activity storage. The game adapter owns its extra state.
pub struct Activities<'a> {
    pub files: &'a mut FileStore,
    pub events: &'a mut BTreeMap<String, Event>,
    pub tasks: &'a mut BTreeMap<String, Task>,
    pub signups: &'a mut BTreeMap<String, BTreeSet<String>>,
    pub checkins: &'a mut BTreeMap<String, BTreeSet<String>>,
}
impl Activities<'_> {
    pub fn create(
        &mut self,
        ctx: &Context<'_>,
        id: String,
        title: String,
        brief_hash: String,
        window: Window,
    ) -> Result<()> {
        let (creator, member) = ctx.member()?;
        if !member.roles.contains("president") {
            return Err(Error::Denied);
        }
        text(&id, 128)?;
        text(&title, 256)?;
        if let Ok(cid) = brief_hash.parse::<protocol::Cid>() {
            self.files.read(&cid)?;
        } else {
            protocol::validate_digest(&brief_hash)?;
        }
        if self.events.len() >= MAX_RECORDS
            || self.events.contains_key(&id)
            || window.opens_ms >= window.closes_ms
            || window.closes_ms > window.starts_ms
            || window.closes_ms <= ctx.now_ms
        {
            return Err(Error::Denied);
        }
        self.events.insert(
            id,
            Event {
                title,
                brief_hash,
                organizer: member.club.clone(),
                creator: creator.into(),
                co_organizers: BTreeSet::new(),
                window,
                phase: Phase::Draft,
                epoch: 1,
            },
        );
        Ok(())
    }
    pub fn add_task(
        &mut self,
        ctx: &Context<'_>,
        event: String,
        id: String,
        title: String,
        due_ms: Option<u64>,
    ) -> Result<()> {
        let parent = self.events.get(&event).ok_or(Error::NotFound)?;
        active(parent)?;
        text(&id, 128)?;
        text(&title, 256)?;
        if !manage(parent, ctx)
            || self.tasks.contains_key(&id)
            || self.tasks.len() >= MAX_RECORDS
            || due_ms.is_some_and(|due| due <= ctx.now_ms)
        {
            return Err(Error::Denied);
        }
        self.tasks.insert(
            id,
            Task {
                event,
                title,
                assignee: None,
                done: false,
                due_ms,
            },
        );
        Ok(())
    }
    pub fn assign(&mut self, ctx: &Context<'_>, task: String, member: String) -> Result<()> {
        let task = self.tasks.get_mut(&task).ok_or(Error::NotFound)?;
        let event = self.events.get(&task.event).ok_or(Error::NotFound)?;
        active(event)?;
        let target = ctx.core.members.get(&member).ok_or(Error::NotFound)?;
        if !manage(event, ctx)
            || task.done
            || (target.club != event.organizer && !event.co_organizers.contains(&target.club))
        {
            return Err(Error::Denied);
        }
        task.assignee = Some(member);
        Ok(())
    }
    pub fn complete(&mut self, ctx: &Context<'_>, task: String) -> Result<()> {
        let task = self.tasks.get_mut(&task).ok_or(Error::NotFound)?;
        let event = self.events.get(&task.event).ok_or(Error::NotFound)?;
        active(event)?;
        if task.done
            || !(manage(event, ctx)
                || ctx
                    .member()
                    .is_ok_and(|(id, _)| task.assignee.as_deref() == Some(id)))
        {
            return Err(Error::Denied);
        }
        task.done = true;
        Ok(())
    }
    pub fn cancel_signup(&mut self, ctx: &Context<'_>, id: String) -> Result<()> {
        let (member, _) = ctx.member()?;
        let event = self.events.get(&id).ok_or(Error::NotFound)?;
        active(event)?;
        if self.checkins.get(&id).is_some_and(|s| s.contains(member)) {
            return Err(Error::Denied);
        }
        if !self.signups.get_mut(&id).is_some_and(|s| s.remove(member)) {
            return Err(Error::NotFound);
        }
        Ok(())
    }
    /// Call after validating the event window and any host-specific enrollment rules.
    pub fn signup(&mut self, id: String, member: &str) -> Result<()> {
        let members = self.signups.entry(id).or_default();
        if members.len() >= MAX_RECORDS || !members.insert(member.into()) {
            return Err(Error::Denied);
        }
        Ok(())
    }
    pub fn set_phase(
        &mut self,
        ctx: &Context<'_>,
        id: &str,
        target: Phase,
        worker: bool,
    ) -> Result<()> {
        let event = self.events.get_mut(id).ok_or(Error::NotFound)?;
        active(event)?;
        if !manage(event, ctx)
            && !(worker && matches!(target, Phase::Done | Phase::Review | Phase::Open))
        {
            return Err(Error::Denied);
        }
        let valid = match target {
            Phase::Review => event.phase == Phase::Draft,
            Phase::Open => event.phase == Phase::Approved && ctx.now_ms < event.window.closes_ms,
            Phase::Done => event.phase == Phase::Open && ctx.now_ms >= event.window.starts_ms,
            Phase::Cancelled => true,
            _ => false,
        };
        if !valid {
            return Err(Error::Denied);
        }
        event.phase = target;
        Ok(())
    }
    pub fn revise(
        &mut self,
        ctx: &Context<'_>,
        id: &str,
        brief_hash: String,
        details: Option<(String, Window)>,
    ) -> Result<()> {
        if let Ok(cid) = brief_hash.parse::<protocol::Cid>() {
            self.files.read(&cid)?;
        } else {
            protocol::validate_digest(&brief_hash)?;
        }
        let event = self.events.get_mut(id).ok_or(Error::NotFound)?;
        active(event)?;
        if !manage(event, ctx)
            || (event.brief_hash == brief_hash
                && details
                    .as_ref()
                    .is_none_or(|(title, window)| *title == event.title && *window == event.window))
        {
            return Err(Error::Denied);
        }
        event.brief_hash = brief_hash;
        if let Some((title, window)) = details {
            event.title = title;
            event.window = window;
        }
        event.epoch = event.epoch.checked_add(1).ok_or(Error::Capacity)?;
        // Material changes always require a fresh review, including already-published events.
        event.phase = Phase::Draft;
        Ok(())
    }
    pub fn checkin(
        &mut self,
        ctx: &Context<'_>,
        id: String,
        checkin_window: Option<(u64, u64)>,
    ) -> Result<()> {
        let (member, _) = ctx.member()?;
        let event = self.events.get(&id).ok_or(Error::NotFound)?;
        if event.phase != Phase::Open
            || checkin_window.map_or(ctx.now_ms < event.window.starts_ms, |(opens, closes)| {
                ctx.now_ms < opens || ctx.now_ms >= closes
            })
            || !self
                .signups
                .get(&id)
                .is_some_and(|members| members.contains(member))
        {
            return Err(Error::Denied);
        }
        if !self.checkins.entry(id).or_default().insert(member.into()) {
            return Err(Error::Denied);
        }
        Ok(())
    }
}
pub fn validate_approval(ctx: &Context<'_>, co_organizers: &BTreeSet<String>) -> Result<()> {
    if !ctx.approved
        || co_organizers.len() > 128
        || co_organizers
            .iter()
            .any(|club| !ctx.core.members.values().any(|m| &m.club == club))
    {
        return Err(Error::Denied);
    }
    Ok(())
}
impl Event {
    pub fn signup_ready(&self, now_ms: u64) -> Result<()> {
        if self.phase != Phase::Open
            || now_ms < self.window.opens_ms
            || now_ms >= self.window.closes_ms
        {
            return Err(Error::Denied);
        }
        Ok(())
    }

    pub fn approve(&mut self, epoch: u64, co_organizers: BTreeSet<String>) -> Result<()> {
        if self.phase != Phase::Review || self.epoch != epoch {
            return Err(Error::Denied);
        }
        self.co_organizers = co_organizers;
        self.phase = Phase::Approved;
        Ok(())
    }
}
