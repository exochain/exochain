// Copyright 2026 Exochain Foundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at:
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

//! Organism root.
//!
//! One organism has one tip. An effect moves that tip only when it is
//! signed, strictly later in HLC order, legal for the current phase, and —
//! when the kind changes authority, price, custody, settlement, or
//! replication — carries a BCTS transcript that has already reached
//! `Approved` or later. A child organism's first effect points at its
//! parent's `FranchiseReplicated` anchor and then keeps its own tip.
//!
//! Object bodies stay content-addressed under their existing domains.
//! This envelope commits to `body_hash`; it does not rehash those domains.

use std::collections::BTreeMap;

use exo_core::bcts::{BailmentTransaction, BctsState, Transaction};
use exo_core::hash::hash_structured;
use exo_core::{Did, Hash256, PublicKey, SecretKey, Signature, Timestamp};
use serde::{Deserialize, Serialize};

use crate::error::EconomyError;
use crate::policy::PricingPolicy;
use crate::store::{EconomyObjectKind, EconomyRecordAnchor};

pub const EFFECT_SIGNING_DOMAIN: &str = "exo.economy.effect.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrganismPhase {
    Assessment,
    Selection,
    Preparation,
    Execution,
    Sustainment,
    Transition,
}

impl OrganismPhase {
    /// The single phase table. Catapult's operational phases mirror this.
    #[must_use]
    pub fn can_transition_to(self, target: Self) -> bool {
        matches!(
            (self, target),
            (Self::Assessment, Self::Selection)
                | (Self::Selection, Self::Preparation | Self::Assessment)
                | (Self::Preparation, Self::Execution | Self::Selection)
                | (Self::Execution, Self::Sustainment)
                | (Self::Sustainment, Self::Transition | Self::Execution)
                | (Self::Transition, Self::Assessment)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectKind {
    OrganismOpened,
    BlueprintPublished,
    PhaseTransition,
    AgentSeated,
    AgentReleased,
    Heartbeat,
    CostRecorded,
    GoalChanged,
    PolicyActivated,
    BailmentBound,
    BailmentReleased,
    FranchiseReplicated,
    Mission,
    ContributionReceipt,
    LegacyReceipt,
    HonorGoodRuleset,
    ValueContributionNode,
    ContributionOffer,
    ContributionAcceptance,
    BailmentTerms,
    BailmentWrapper,
    AdoptionEvent,
    UseEvent,
    ValueEvent,
    MissionSettlement,
    AutomatedSettlementEvent,
}

impl EffectKind {
    #[must_use]
    pub fn object_kind(self) -> EconomyObjectKind {
        match self {
            Self::OrganismOpened => EconomyObjectKind::OrganismOpened,
            Self::BlueprintPublished => EconomyObjectKind::BlueprintPublished,
            Self::PhaseTransition => EconomyObjectKind::PhaseTransition,
            Self::AgentSeated => EconomyObjectKind::AgentSeated,
            Self::AgentReleased => EconomyObjectKind::AgentReleased,
            Self::Heartbeat => EconomyObjectKind::Heartbeat,
            Self::CostRecorded => EconomyObjectKind::CostRecorded,
            Self::GoalChanged => EconomyObjectKind::GoalChanged,
            Self::PolicyActivated => EconomyObjectKind::PolicyActivated,
            Self::BailmentBound => EconomyObjectKind::BailmentBound,
            Self::BailmentReleased => EconomyObjectKind::BailmentReleased,
            Self::FranchiseReplicated => EconomyObjectKind::FranchiseReplicated,
            Self::Mission => EconomyObjectKind::Mission,
            Self::ContributionReceipt => EconomyObjectKind::ContributionReceipt,
            Self::LegacyReceipt => EconomyObjectKind::LegacyReceipt,
            Self::HonorGoodRuleset => EconomyObjectKind::HonorGoodRuleset,
            Self::ValueContributionNode => EconomyObjectKind::ValueContributionNode,
            Self::ContributionOffer => EconomyObjectKind::ContributionOffer,
            Self::ContributionAcceptance => EconomyObjectKind::ContributionAcceptance,
            Self::BailmentTerms => EconomyObjectKind::BailmentTerms,
            Self::BailmentWrapper => EconomyObjectKind::BailmentWrapper,
            Self::AdoptionEvent => EconomyObjectKind::AdoptionEvent,
            Self::UseEvent => EconomyObjectKind::UseEvent,
            Self::ValueEvent => EconomyObjectKind::ValueEvent,
            Self::MissionSettlement => EconomyObjectKind::MissionSettlement,
            Self::AutomatedSettlementEvent => EconomyObjectKind::AutomatedSettlementEvent,
        }
    }

    #[must_use]
    pub fn is_constitutional(self, phase_target: Option<OrganismPhase>) -> bool {
        match self {
            Self::PhaseTransition => phase_target == Some(OrganismPhase::Transition),
            Self::OrganismOpened
            | Self::BlueprintPublished
            | Self::PolicyActivated
            | Self::BailmentBound
            | Self::BailmentReleased
            | Self::FranchiseReplicated
            | Self::AgentSeated
            | Self::AgentReleased
            | Self::MissionSettlement
            | Self::AutomatedSettlementEvent => true,
            Self::Heartbeat
            | Self::CostRecorded
            | Self::GoalChanged
            | Self::Mission
            | Self::ContributionReceipt
            | Self::LegacyReceipt
            | Self::HonorGoodRuleset
            | Self::ValueContributionNode
            | Self::ContributionOffer
            | Self::ContributionAcceptance
            | Self::BailmentTerms
            | Self::BailmentWrapper
            | Self::AdoptionEvent
            | Self::UseEvent
            | Self::ValueEvent => false,
        }
    }

    #[must_use]
    fn requires_active_bailment(self) -> bool {
        matches!(
            self,
            Self::AdoptionEvent
                | Self::UseEvent
                | Self::ValueEvent
                | Self::MissionSettlement
                | Self::AutomatedSettlementEvent
        )
    }
}

/// Signed envelope that moves one organism tip.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Effect {
    pub organism_id: Hash256,
    pub actor_did: Did,
    pub kind: EffectKind,
    pub body_hash: Hash256,
    pub previous_tip: Hash256,
    pub created_at: Timestamp,
    /// On open, this equals `previous_tip` (zero, or the parent replication anchor).
    /// On every later effect it is zero.
    pub parent_anchor: Hash256,
    pub phase_target: Option<OrganismPhase>,
    pub roster_slot: Option<String>,
    pub roster_did: Option<Did>,
    pub child_organism_id: Option<Hash256>,
    pub child_constitution_hash: Option<Hash256>,
    pub bailment_hash: Option<Hash256>,
    pub bcts: Option<Transaction>,
    pub signature: Signature,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganismHead {
    pub organism_id: Hash256,
    pub tip: Hash256,
    pub tip_time: Timestamp,
    pub phase: OrganismPhase,
    pub authority_root: Did,
    pub constitution_hash: Hash256,
    pub parent_anchor: Hash256,
    pub roster: BTreeMap<String, Did>,
    pub bailment_active: bool,
    pub bailment_hash: Hash256,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admission {
    pub head: OrganismHead,
    pub object_kind: EconomyObjectKind,
    pub object_id: Hash256,
    pub object_hash: Hash256,
    /// Child organism that may open against the anchor this admission produces.
    pub binds_child: Option<Hash256>,
    pub activated_policy: Option<PricingPolicy>,
}

#[derive(Serialize)]
struct EffectSigningPayload<'a> {
    domain: &'static str,
    organism_id: &'a Hash256,
    actor_did: &'a Did,
    kind: EffectKind,
    body_hash: &'a Hash256,
    previous_tip: &'a Hash256,
    created_at: &'a Timestamp,
    parent_anchor: &'a Hash256,
    phase_target: Option<OrganismPhase>,
    roster_slot: Option<&'a str>,
    roster_did: Option<&'a Did>,
    child_organism_id: Option<&'a Hash256>,
    child_constitution_hash: Option<&'a Hash256>,
    bailment_hash: Option<&'a Hash256>,
    bcts: Option<&'a Transaction>,
}

pub fn effect_signing_hash(effect: &Effect) -> Result<Hash256, EconomyError> {
    hash_structured(&EffectSigningPayload {
        domain: EFFECT_SIGNING_DOMAIN,
        organism_id: &effect.organism_id,
        actor_did: &effect.actor_did,
        kind: effect.kind,
        body_hash: &effect.body_hash,
        previous_tip: &effect.previous_tip,
        created_at: &effect.created_at,
        parent_anchor: &effect.parent_anchor,
        phase_target: effect.phase_target,
        roster_slot: effect.roster_slot.as_deref(),
        roster_did: effect.roster_did.as_ref(),
        child_organism_id: effect.child_organism_id.as_ref(),
        child_constitution_hash: effect.child_constitution_hash.as_ref(),
        bailment_hash: effect.bailment_hash.as_ref(),
        bcts: effect.bcts.as_ref(),
    })
    .map_err(EconomyError::from)
}

pub fn sign_effect(effect: &mut Effect, secret: &SecretKey) -> Result<(), EconomyError> {
    let hash = effect_signing_hash(effect)?;
    effect.signature = exo_core::crypto::sign(hash.as_bytes(), secret);
    Ok(())
}

pub fn verify_effect_signature(effect: &Effect, public_key: &PublicKey) -> Result<(), EconomyError> {
    let hash = effect_signing_hash(effect)?;
    if exo_core::crypto::verify(hash.as_bytes(), &effect.signature, public_key) {
        Ok(())
    } else {
        Err(EconomyError::InvalidInput {
            reason: "effect signature did not verify for actor public key".into(),
        })
    }
}

fn require_approved_bcts(effect: &Effect) -> Result<(), EconomyError> {
    let transcript = effect.bcts.as_ref().ok_or_else(|| EconomyError::InvalidInput {
        reason: "constitutional effect requires a BCTS transcript".into(),
    })?;
    transcript.verify_receipt_chain().map_err(EconomyError::from)?;
    if !matches!(
        transcript.state(),
        BctsState::Approved | BctsState::Executed | BctsState::Recorded | BctsState::Closed
    ) {
        return Err(EconomyError::InvalidInput {
            reason: format!(
                "constitutional effect BCTS state is {}, expected Approved or later",
                transcript.state()
            ),
        });
    }
    let last = transcript.transitions().last().ok_or_else(|| {
        EconomyError::InvalidInput {
            reason: "constitutional effect BCTS transcript is empty".into(),
        }
    })?;
    if last.actor_did != effect.actor_did {
        return Err(EconomyError::InvalidInput {
            reason: "BCTS transcript actor does not match effect actor".into(),
        });
    }
    Ok(())
}

fn actor_is_seated(head: &OrganismHead, actor: &Did) -> bool {
    actor == &head.authority_root || head.roster.values().any(|did| did == actor)
}

/// Admit one effect against the current head.
///
/// `parent_anchor` is the anchor named by `previous_tip` when that tip is not
/// zero. `replication_child` is the child organism id bound to that anchor.
pub fn admit(
    head: Option<&OrganismHead>,
    effect: &Effect,
    actor_key: &PublicKey,
    parent_anchor: Option<&EconomyRecordAnchor>,
    replication_child: Option<Hash256>,
    activated_policy: Option<PricingPolicy>,
) -> Result<Admission, EconomyError> {
    verify_effect_signature(effect, actor_key)?;
    if effect.body_hash == Hash256::ZERO {
        return Err(EconomyError::InvalidInput {
            reason: "effect body_hash must not be zero".into(),
        });
    }
    if effect.created_at == Timestamp::ZERO {
        return Err(EconomyError::InvalidInput {
            reason: "effect created_at must not be zero".into(),
        });
    }
    if effect.organism_id == Hash256::ZERO {
        return Err(EconomyError::InvalidInput {
            reason: "effect organism_id must not be zero".into(),
        });
    }
    if effect.kind.is_constitutional(effect.phase_target) {
        require_approved_bcts(effect)?;
    } else if effect.bcts.is_some() {
        return Err(EconomyError::InvalidInput {
            reason: "routine effect must not carry a BCTS transcript".into(),
        });
    }

    if effect.kind == EffectKind::OrganismOpened {
        return admit_open(head, effect, parent_anchor, replication_child);
    }

    let current = head.ok_or_else(|| EconomyError::InvalidInput {
        reason: "effect requires an open organism".into(),
    })?;
    if current.organism_id != effect.organism_id {
        return Err(EconomyError::InvalidInput {
            reason: "effect organism_id does not match the head".into(),
        });
    }
    if effect.previous_tip != current.tip {
        return Err(EconomyError::InvalidInput {
            reason: "effect previous_tip does not match the organism tip".into(),
        });
    }
    if effect.parent_anchor != Hash256::ZERO {
        return Err(EconomyError::InvalidInput {
            reason: "parent_anchor is only set on OrganismOpened".into(),
        });
    }
    if effect.created_at <= current.tip_time {
        return Err(EconomyError::InvalidInput {
            reason: "effect created_at must be strictly after the organism tip time".into(),
        });
    }
    if !actor_is_seated(current, &effect.actor_did) {
        return Err(EconomyError::InvalidInput {
            reason: "effect actor is not the authority root or a seated agent".into(),
        });
    }
    if effect.kind.requires_active_bailment() && !current.bailment_active {
        return Err(EconomyError::InvalidInput {
            reason: "value effect requires an active bailment binding".into(),
        });
    }

    let mut next = current.clone();
    next.tip_time = effect.created_at;
    let mut binds_child = None;
    let mut policy_out = None;

    match effect.kind {
        EffectKind::OrganismOpened => unreachable!("open is handled above"),
        EffectKind::PhaseTransition => {
            let target = effect.phase_target.ok_or_else(|| EconomyError::InvalidInput {
                reason: "phase transition requires phase_target".into(),
            })?;
            if !current.phase.can_transition_to(target) {
                return Err(EconomyError::InvalidInput {
                    reason: format!(
                        "phase transition from {:?} to {:?} is not allowed",
                        current.phase, target
                    ),
                });
            }
            next.phase = target;
        }
        EffectKind::AgentSeated => {
            if effect.actor_did != current.authority_root {
                return Err(EconomyError::InvalidInput {
                    reason: "only the authority root may seat an agent".into(),
                });
            }
            let slot = effect
                .roster_slot
                .as_deref()
                .filter(|slot| !slot.is_empty())
                .ok_or_else(|| EconomyError::InvalidInput {
                    reason: "agent seating requires a non-empty roster slot".into(),
                })?;
            let seated = effect.roster_did.clone().ok_or_else(|| EconomyError::InvalidInput {
                reason: "agent seating requires roster_did".into(),
            })?;
            if next.roster.contains_key(slot) {
                return Err(EconomyError::InvalidInput {
                    reason: format!("roster slot {slot} is already seated"),
                });
            }
            next.roster.insert(slot.to_string(), seated);
        }
        EffectKind::AgentReleased => {
            if effect.actor_did != current.authority_root {
                return Err(EconomyError::InvalidInput {
                    reason: "only the authority root may release an agent".into(),
                });
            }
            let slot = effect
                .roster_slot
                .as_deref()
                .filter(|slot| !slot.is_empty())
                .ok_or_else(|| EconomyError::InvalidInput {
                    reason: "agent release requires a non-empty roster slot".into(),
                })?;
            if next.roster.remove(slot).is_none() {
                return Err(EconomyError::InvalidInput {
                    reason: format!("roster slot {slot} is empty"),
                });
            }
        }
        EffectKind::PolicyActivated => {
            let policy = activated_policy.ok_or_else(|| EconomyError::InvalidInput {
                reason: "policy activation requires the policy body".into(),
            })?;
            policy.validate()?;
            let digest = hash_structured(&policy)?;
            if digest != effect.body_hash {
                return Err(EconomyError::HashMismatch {
                    field: "effect.body_hash",
                });
            }
            policy_out = Some(policy);
        }
        EffectKind::BailmentBound => {
            let hash = effect.bailment_hash.ok_or_else(|| EconomyError::InvalidInput {
                reason: "bailment binding requires bailment_hash".into(),
            })?;
            if hash == Hash256::ZERO {
                return Err(EconomyError::InvalidInput {
                    reason: "bailment_hash must not be zero".into(),
                });
            }
            next.bailment_active = true;
            next.bailment_hash = hash;
        }
        EffectKind::BailmentReleased => {
            if !current.bailment_active {
                return Err(EconomyError::InvalidInput {
                    reason: "bailment release requires an active binding".into(),
                });
            }
            next.bailment_active = false;
            next.bailment_hash = Hash256::ZERO;
        }
        EffectKind::FranchiseReplicated => {
            if current.phase != OrganismPhase::Transition {
                return Err(EconomyError::InvalidInput {
                    reason: "replication is only admitted in Transition".into(),
                });
            }
            let child = effect.child_organism_id.ok_or_else(|| EconomyError::InvalidInput {
                reason: "replication requires child_organism_id".into(),
            })?;
            let constitution = effect
                .child_constitution_hash
                .ok_or_else(|| EconomyError::InvalidInput {
                    reason: "replication requires child_constitution_hash".into(),
                })?;
            if child == Hash256::ZERO || constitution == Hash256::ZERO {
                return Err(EconomyError::InvalidInput {
                    reason: "replication child id and constitution hash must not be zero".into(),
                });
            }
            binds_child = Some(child);
        }
        EffectKind::Heartbeat
        | EffectKind::CostRecorded
        | EffectKind::GoalChanged
        | EffectKind::AdoptionEvent
        | EffectKind::UseEvent
        | EffectKind::ValueEvent => {
            if !matches!(
                current.phase,
                OrganismPhase::Execution | OrganismPhase::Sustainment | OrganismPhase::Transition
            ) {
                return Err(EconomyError::InvalidInput {
                    reason: "operational effect requires Execution, Sustainment, or Transition"
                        .into(),
                });
            }
        }
        EffectKind::BlueprintPublished
        | EffectKind::Mission
        | EffectKind::ContributionReceipt
        | EffectKind::LegacyReceipt
        | EffectKind::HonorGoodRuleset
        | EffectKind::ValueContributionNode
        | EffectKind::ContributionOffer
        | EffectKind::ContributionAcceptance
        | EffectKind::BailmentTerms
        | EffectKind::BailmentWrapper
        | EffectKind::MissionSettlement
        | EffectKind::AutomatedSettlementEvent => {}
    }

    let effect_hash = effect_signing_hash(effect)?;
    Ok(Admission {
        head: next,
        object_kind: effect.kind.object_kind(),
        object_id: effect_hash,
        object_hash: effect.body_hash,
        binds_child,
        activated_policy: policy_out,
    })
}

fn admit_open(
    head: Option<&OrganismHead>,
    effect: &Effect,
    parent_anchor: Option<&EconomyRecordAnchor>,
    replication_child: Option<Hash256>,
) -> Result<Admission, EconomyError> {
    if head.is_some() {
        return Err(EconomyError::InvalidInput {
            reason: "organism is already open".into(),
        });
    }
    if effect.parent_anchor != effect.previous_tip {
        return Err(EconomyError::InvalidInput {
            reason: "OrganismOpened parent_anchor must equal previous_tip".into(),
        });
    }
    if effect.organism_id != effect.body_hash {
        return Err(EconomyError::InvalidInput {
            reason: "OrganismOpened organism_id must equal the constitution body_hash".into(),
        });
    }
    if effect.previous_tip == Hash256::ZERO {
        if parent_anchor.is_some() || replication_child.is_some() {
            return Err(EconomyError::InvalidInput {
                reason: "a root organism must not name a parent anchor".into(),
            });
        }
    } else {
        let parent = parent_anchor.ok_or_else(|| EconomyError::InvalidInput {
            reason: "child organism previous_tip does not resolve".into(),
        })?;
        if parent.object_kind != EconomyObjectKind::FranchiseReplicated {
            return Err(EconomyError::InvalidInput {
                reason: "child organism genesis must point at FranchiseReplicated".into(),
            });
        }
        if replication_child != Some(effect.organism_id) {
            return Err(EconomyError::InvalidInput {
                reason: "parent replication does not name this child organism".into(),
            });
        }
    }

    let effect_hash = effect_signing_hash(effect)?;
    Ok(Admission {
        head: OrganismHead {
            organism_id: effect.organism_id,
            tip: Hash256::ZERO,
            tip_time: effect.created_at,
            phase: OrganismPhase::Assessment,
            authority_root: effect.actor_did.clone(),
            constitution_hash: effect.body_hash,
            parent_anchor: effect.previous_tip,
            roster: BTreeMap::new(),
            bailment_active: false,
            bailment_hash: Hash256::ZERO,
        },
        object_kind: EconomyObjectKind::OrganismOpened,
        object_id: effect_hash,
        object_hash: effect.body_hash,
        binds_child: None,
        activated_policy: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use exo_core::bcts::{BailmentTransaction, BctsTransitionRequest};
    use exo_core::hlc::HybridClock;
    use exo_core::CorrelationId;

    fn keypair() -> (PublicKey, SecretKey) {
        exo_core::crypto::generate_keypair()
    }

    fn did(name: &str) -> Did {
        Did::new(&format!("did:exo:{name}")).unwrap()
    }

    fn h(byte: u8) -> Hash256 {
        Hash256::from_bytes([byte; 32])
    }

    fn approved_bcts(actor: &Did) -> Transaction {
        let mut clock = HybridClock::new();
        let mut tx = Transaction::new(CorrelationId::from_uuid(uuid::Uuid::from_u128(7)));
        let approve = |_: &BctsTransitionRequest| Ok(());
        for state in [
            BctsState::Submitted,
            BctsState::IdentityResolved,
            BctsState::ConsentValidated,
            BctsState::Deliberated,
            BctsState::Verified,
            BctsState::Governed,
            BctsState::Approved,
        ] {
            tx.transition(state, actor, &mut clock, &approve).unwrap();
        }
        tx
    }

    fn signed(mut effect: Effect, secret: &SecretKey) -> Effect {
        sign_effect(&mut effect, secret).unwrap();
        effect
    }

    fn open_effect(actor: &Did, secret: &SecretKey) -> Effect {
        signed(
            Effect {
                organism_id: h(0xA1),
                actor_did: actor.clone(),
                kind: EffectKind::OrganismOpened,
                body_hash: h(0xA1),
                previous_tip: Hash256::ZERO,
                created_at: Timestamp::new(2_000, 0),
                parent_anchor: Hash256::ZERO,
                phase_target: None,
                roster_slot: None,
                roster_did: None,
                child_organism_id: None,
                child_constitution_hash: None,
                bailment_hash: None,
                bcts: Some(approved_bcts(actor)),
                signature: Signature::from_bytes([0u8; 64]),
            },
            secret,
        )
    }

    #[test]
    fn open_rejects_a_bad_signature_and_a_transcript_that_is_not_approved() {
        let (public, secret) = keypair();
        let actor = did("root");
        let mut effect = open_effect(&actor, &secret);
        effect.signature = Signature::from_bytes([9u8; 64]);
        assert!(admit(None, &effect, &public, None, None, None).is_err());

        let mut unsigned = open_effect(&actor, &secret);
        unsigned.bcts = None;
        sign_effect(&mut unsigned, &secret).unwrap();
        assert!(admit(None, &unsigned, &public, None, None, None).is_err());
    }

    #[test]
    fn heartbeat_cannot_move_time_backward_or_skip_the_tip() {
        let (public, secret) = keypair();
        let actor = did("root");
        let opened = admit(None, &open_effect(&actor, &secret), &public, None, None, None).unwrap();
        let mut head = opened.head;
        head.tip = h(0x11);
        head.phase = OrganismPhase::Execution;

        let late = signed(
            Effect {
                organism_id: head.organism_id,
                actor_did: actor.clone(),
                kind: EffectKind::Heartbeat,
                body_hash: h(0x22),
                previous_tip: head.tip,
                created_at: Timestamp::new(1_000, 0),
                parent_anchor: Hash256::ZERO,
                phase_target: None,
                roster_slot: None,
                roster_did: None,
                child_organism_id: None,
                child_constitution_hash: None,
                bailment_hash: None,
                bcts: None,
                signature: Signature::from_bytes([0u8; 64]),
            },
            &secret,
        );
        assert!(admit(Some(&head), &late, &public, None, None, None).is_err());

        let mut forked = late;
        forked.created_at = Timestamp::new(3_000, 0);
        forked.previous_tip = h(0x99);
        sign_effect(&mut forked, &secret).unwrap();
        assert!(admit(Some(&head), &forked, &public, None, None, None).is_err());
    }

    #[test]
    fn value_effect_requires_a_binding_and_replication_requires_transition() {
        let (public, secret) = keypair();
        let actor = did("root");
        let opened = admit(None, &open_effect(&actor, &secret), &public, None, None, None).unwrap();
        let mut head = opened.head;
        head.tip = h(0x11);
        head.phase = OrganismPhase::Execution;

        let use_effect = signed(
            Effect {
                organism_id: head.organism_id,
                actor_did: actor.clone(),
                kind: EffectKind::UseEvent,
                body_hash: h(0x33),
                previous_tip: head.tip,
                created_at: Timestamp::new(4_000, 0),
                parent_anchor: Hash256::ZERO,
                phase_target: None,
                roster_slot: None,
                roster_did: None,
                child_organism_id: None,
                child_constitution_hash: None,
                bailment_hash: None,
                bcts: None,
                signature: Signature::from_bytes([0u8; 64]),
            },
            &secret,
        );
        assert!(admit(Some(&head), &use_effect, &public, None, None, None).is_err());

        let replicate = signed(
            Effect {
                organism_id: head.organism_id,
                actor_did: actor.clone(),
                kind: EffectKind::FranchiseReplicated,
                body_hash: h(0x44),
                previous_tip: head.tip,
                created_at: Timestamp::new(4_000, 0),
                parent_anchor: Hash256::ZERO,
                phase_target: None,
                roster_slot: None,
                roster_did: None,
                child_organism_id: Some(h(0xB2)),
                child_constitution_hash: Some(h(0xC2)),
                bailment_hash: None,
                bcts: Some(approved_bcts(&actor)),
                signature: Signature::from_bytes([0u8; 64]),
            },
            &secret,
        );
        assert!(admit(Some(&head), &replicate, &public, None, None, None).is_err());

        head.phase = OrganismPhase::Transition;
        let admitted = admit(Some(&head), &replicate, &public, None, None, None).unwrap();
        assert_eq!(admitted.binds_child, Some(h(0xB2)));
    }

    #[test]
    fn child_genesis_points_at_the_parent_replication_anchor() {
        use crate::store::InMemoryEconomyStore;

        let (public, secret) = keypair();
        let actor = did("root");
        let mut store = InMemoryEconomyStore::new();
        let opened = store
            .append_effect(open_effect(&actor, &secret), &public, None)
            .unwrap();
        let mut at = 3_000u64;
        for target in [
            OrganismPhase::Selection,
            OrganismPhase::Preparation,
            OrganismPhase::Execution,
            OrganismPhase::Sustainment,
            OrganismPhase::Transition,
        ] {
            let head = store.organism(&h(0xA1)).unwrap().clone();
            let constitutional = target == OrganismPhase::Transition;
            let mut effect = Effect {
                organism_id: head.organism_id,
                actor_did: actor.clone(),
                kind: EffectKind::PhaseTransition,
                body_hash: Hash256::from_bytes({
                    let mut bytes = [0u8; 32];
                    bytes[0] = at as u8;
                    bytes
                }),
                previous_tip: head.tip,
                created_at: Timestamp::new(at, 0),
                parent_anchor: Hash256::ZERO,
                phase_target: Some(target),
                roster_slot: None,
                roster_did: None,
                child_organism_id: None,
                child_constitution_hash: None,
                bailment_hash: None,
                bcts: constitutional.then(|| approved_bcts(&actor)),
                signature: Signature::from_bytes([0u8; 64]),
            };
            sign_effect(&mut effect, &secret).unwrap();
            store.append_effect(effect, &public, None).unwrap();
            at += 1_000;
        }

        let head = store.organism(&h(0xA1)).unwrap().clone();
        assert_eq!(head.phase, OrganismPhase::Transition);
        let mut replicate = Effect {
            organism_id: head.organism_id,
            actor_did: actor.clone(),
            kind: EffectKind::FranchiseReplicated,
            body_hash: h(0x44),
            previous_tip: head.tip,
            created_at: Timestamp::new(at, 0),
            parent_anchor: Hash256::ZERO,
            phase_target: None,
            roster_slot: None,
            roster_did: None,
            child_organism_id: Some(h(0xB2)),
            child_constitution_hash: Some(h(0xB2)),
            bailment_hash: None,
            bcts: Some(approved_bcts(&actor)),
            signature: Signature::from_bytes([0u8; 64]),
        };
        sign_effect(&mut replicate, &secret).unwrap();
        let replication = store.append_effect(replicate, &public, None).unwrap();
        assert_ne!(replication.anchor_hash, opened.anchor_hash);

        let mut child = Effect {
            organism_id: h(0xB2),
            actor_did: actor.clone(),
            kind: EffectKind::OrganismOpened,
            body_hash: h(0xB2),
            previous_tip: replication.anchor_hash,
            created_at: Timestamp::new(at + 1_000, 0),
            parent_anchor: replication.anchor_hash,
            phase_target: None,
            roster_slot: None,
            roster_did: None,
            child_organism_id: None,
            child_constitution_hash: None,
            bailment_hash: None,
            bcts: Some(approved_bcts(&actor)),
            signature: Signature::from_bytes([0u8; 64]),
        };
        sign_effect(&mut child, &secret).unwrap();
        let child_anchor = store.append_effect(child, &public, None).unwrap();
        let child_head = store.organism(&h(0xB2)).unwrap();
        let parent_head = store.organism(&h(0xA1)).unwrap();
        assert_eq!(child_head.parent_anchor, replication.anchor_hash);
        assert_eq!(child_head.tip, child_anchor.anchor_hash);
        assert_eq!(parent_head.tip, replication.anchor_hash);
        assert_ne!(child_head.tip, parent_head.tip);
    }

    #[test]
    fn policy_activation_rejects_a_body_that_does_not_hash_to_the_commitment() {
        let (public, secret) = keypair();
        let actor = did("root");
        let opened = admit(None, &open_effect(&actor, &secret), &public, None, None, None).unwrap();
        let mut head = opened.head;
        head.tip = h(0x11);
        let policy = PricingPolicy::zero_launch_default();
        let effect = signed(
            Effect {
                organism_id: head.organism_id,
                actor_did: actor,
                kind: EffectKind::PolicyActivated,
                body_hash: h(0x55),
                previous_tip: head.tip,
                created_at: Timestamp::new(5_000, 0),
                parent_anchor: Hash256::ZERO,
                phase_target: None,
                roster_slot: None,
                roster_did: None,
                child_organism_id: None,
                child_constitution_hash: None,
                bailment_hash: None,
                bcts: Some(approved_bcts(&did("root"))),
                signature: Signature::from_bytes([0u8; 64]),
            },
            &secret,
        );
        let err = admit(Some(&head), &effect, &public, None, None, Some(policy)).unwrap_err();
        assert!(matches!(err, EconomyError::HashMismatch { .. }));
    }
}
