//! Signed approvals for tests that hold a facade book. Included by path.
//!
//! An approval counts only with its approver's signature (plan §14.5,
//! fa-z46b), so a fixture that records one registers a real Ed25519 key for
//! that principal first. Each principal has its own key; a test about shared,
//! rotated or retired keys registers them itself.

// Each including target uses the entry points its book handle needs.
#![allow(dead_code)]

use asupersync::fs::Vfs;
use fa::{AsyncBook, Book, Outcome, SigningKey};
use fa_journal::refusal::code;
use fa_journal::{Approved, Capability};
use fa_model::EntryPayload;
use fa_time::DateDay;
use fgdb_types::VId;
use fgdb_types::context::PurposeContexts;

const KEY_NAME: &[u8] = b"fixture-principal-key";
const KEY_NOTE: &str = "Register the fixture approver's signing key";

/// `principal`'s own signing key.
pub(crate) fn signing_key(principal: VId) -> SigningKey {
    SigningKey::from_seed(&fa_model::domain_digest(
        KEY_NAME,
        &[&principal.0.to_le_bytes()],
    ))
}

fn registrar(principal: VId) -> Capability {
    Capability::embedded(principal, &["approve"]).expect("a registered op")
}

fn registered_on() -> DateDay {
    DateDay::from_ymd(2026, 1, 1).expect("a civil date")
}

/// Approve `digest` as `capability`'s holder does. The unsigned approval is
/// tried first: any refusal about the approval itself comes back with nothing
/// written, and the one that must follow otherwise, FA-REF-205, is answered by
/// registering the holder's key (one commit, the first time only) and signing.
pub(crate) trait ApproveWithKey {
    fn approve_with_key(&mut self, capability: Capability, digest: [u8; 32]) -> Outcome<Approved>;

    /// The same over the whole entry, which also admits its scope.
    fn approve_entry_with_key(
        &mut self,
        capability: Capability,
        proposal: &EntryPayload,
    ) -> Outcome<Approved>;

    /// Register `principal`'s key and have this handle sign with it, for the
    /// verbs that approve a whole review.
    fn hold_key_of(&mut self, principal: VId);
}

impl ApproveWithKey for Book {
    fn approve_with_key(&mut self, capability: Capability, digest: [u8; 32]) -> Outcome<Approved> {
        let refused = self
            .approve(capability.clone(), digest)?
            .expect_err("an unsigned approval was recorded");
        if refused.code != code::APPROVAL_SIGNATURE {
            return Ok(Err(refused));
        }
        let principal = capability.holder();
        let key = signing_key(principal);
        self.register_principal_key(
            registrar(principal),
            &key,
            None,
            registered_on(),
            KEY_NAME,
            KEY_NOTE,
        )?
        .expect("the approver's key registers");
        self.approve_signed(capability, digest, &key)
    }

    fn approve_entry_with_key(
        &mut self,
        capability: Capability,
        proposal: &EntryPayload,
    ) -> Outcome<Approved> {
        let refused = self
            .approve_entry(capability.clone(), proposal)?
            .expect_err("an unsigned approval was recorded");
        if refused.code != code::APPROVAL_SIGNATURE {
            return Ok(Err(refused));
        }
        let principal = capability.holder();
        let key = signing_key(principal);
        self.register_principal_key(
            registrar(principal),
            &key,
            None,
            registered_on(),
            KEY_NAME,
            KEY_NOTE,
        )?
        .expect("the approver's key registers");
        self.approve_entry_signed(capability, proposal, &key)
    }

    fn hold_key_of(&mut self, principal: VId) {
        self.register_principal_key(
            registrar(principal),
            &signing_key(principal),
            None,
            registered_on(),
            KEY_NAME,
            KEY_NOTE,
        )
        .expect("the book answers")
        .expect("the approver's key registers");
        self.sign_with_principal_key(signing_key(principal));
    }
}

/// [`ApproveWithKey`] for a caller-driven book.
pub(crate) trait ApproveWithKeyAsync {
    async fn approve_with_key(
        &mut self,
        cx: &PurposeContexts,
        capability: Capability,
        digest: [u8; 32],
    ) -> Outcome<Approved>;

    async fn hold_key_of(&mut self, cx: &PurposeContexts, principal: VId);
}

impl<V: Vfs + Clone, B: Vfs + Clone> ApproveWithKeyAsync for AsyncBook<V, B> {
    async fn approve_with_key(
        &mut self,
        cx: &PurposeContexts,
        capability: Capability,
        digest: [u8; 32],
    ) -> Outcome<Approved> {
        let refused = self
            .approve(cx, capability.clone(), digest)
            .await?
            .expect_err("an unsigned approval was recorded");
        if refused.code != code::APPROVAL_SIGNATURE {
            return Ok(Err(refused));
        }
        let principal = capability.holder();
        let key = signing_key(principal);
        self.register_principal_key(
            cx,
            registrar(principal),
            &key,
            None,
            registered_on(),
            KEY_NAME,
            KEY_NOTE,
        )
        .await?
        .expect("the approver's key registers");
        self.approve_signed(cx, capability, digest, &key).await
    }

    async fn hold_key_of(&mut self, cx: &PurposeContexts, principal: VId) {
        self.register_principal_key(
            cx,
            registrar(principal),
            &signing_key(principal),
            None,
            registered_on(),
            KEY_NAME,
            KEY_NOTE,
        )
        .await
        .expect("the book answers")
        .expect("the approver's key registers");
        self.sign_with_principal_key(signing_key(principal));
    }
}
