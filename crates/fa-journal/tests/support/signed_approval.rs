//! Signed approvals for the tests of crates that cannot import fa-notary's
//! Ed25519 (the kernel and the layers directly above it). Included by path.
//!
//! An approval counts only with its approver's signature (plan §14.5,
//! fa-z46b), so every fixture that records one registers a key first,
//! through the same native protocol the product uses: possession proof,
//! rotation endorsement, key chain and approval digest are all checked by
//! the kernel. Only the signature primitive is a stand-in. It binds the key
//! and the message but is not secret, so it proves nothing outside a test.

// Each including target uses the entry points it needs.
#![allow(dead_code)]

use asupersync::fs::Vfs;
use fa_journal::policy::{
    ApprovalRequest, Approved, SignedBy, record_signed_approval, record_signed_approval_for,
    security_policy_epoch,
};
use fa_journal::principal_key::{
    Approval, KeyRegistered, PrincipalKey, PrincipalKeyRequest, PrincipalSignature,
    PrincipalSigner, SCHEME_ED25519, SignatureVerifier, approval_message, read_principal_keys,
    register_principal_key,
};
use fa_journal::refusal::code;
use fa_journal::{BookContext, Capability, KernelError, Op, Refusal};
use fa_model::{EntryPayload, Erasable, domain_digest};
use fa_time::DateDay;
use fgdb::Database;
use fgdb_types::VId;
use fgdb_types::context::PurposeContexts;

#[derive(Debug)]
pub(crate) struct FixtureVerifier;

pub(crate) fn fixture_signature(key: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let mut signature = [0; 64];
    signature[..32].copy_from_slice(&domain_digest(
        b"class-approval-signature-a",
        &[key, message],
    ));
    signature[32..].copy_from_slice(&domain_digest(
        b"class-approval-signature-b",
        &[key, message],
    ));
    signature
}

impl SignatureVerifier for FixtureVerifier {
    fn verify_ed25519(&self, public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
        fixture_signature(public_key, message)
            .iter()
            .zip(signature)
            .fold(0u8, |difference, (expected, observed)| {
                difference | (expected ^ observed)
            })
            == 0
    }
}

/// The stand-in key whose public half is `.0`.
#[derive(Debug)]
pub(crate) struct FixtureKey([u8; 32]);

impl PrincipalSigner for FixtureKey {
    fn public_key(&self) -> [u8; 32] {
        self.0
    }

    fn sign_ed25519(&self, message: &[u8]) -> [u8; 64] {
        fixture_signature(&self.0, message)
    }
}

/// `principal`'s registered key, for what else it must sign once it has one.
pub(crate) fn current_signer<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    principal: VId,
) -> Result<Option<FixtureKey>, KernelError> {
    Ok(read_principal_keys(db, book, principal)?
        .last()
        .map(|current| FixtureKey(current.key.public_key)))
}

/// Register `public_key` as the next generation of `principal`'s chain, as
/// that principal, endorsed by its current key when it has one.
pub(crate) async fn register_key<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    principal: VId,
    public_key: [u8; 32],
) -> Result<Result<KeyRegistered, Refusal>, KernelError> {
    let endorse = read_principal_keys(db, book, principal)?
        .last()
        .map(|previous| FixtureKey(previous.key.public_key));
    let endorse = endorse.as_ref().map(|key| key as &dyn PrincipalSigner);
    register_signer(
        db,
        ctx,
        book,
        principal,
        &FixtureKey(public_key),
        endorse,
        &FixtureVerifier,
    )
    .await
}

async fn register_signer<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    principal: VId,
    signer: &dyn PrincipalSigner,
    endorse: Option<&dyn PrincipalSigner>,
    verifier: &'static dyn SignatureVerifier,
) -> Result<Result<KeyRegistered, Refusal>, KernelError> {
    let chain = read_principal_keys(db, book, principal)?;
    let mut key = PrincipalKey {
        book_id: book.book_id,
        principal,
        generation: u32::try_from(chain.len()).expect("a bounded key chain"),
        public_key: signer.public_key(),
        possession: [0; 64],
        endorsement: None,
    };
    let message = key.message();
    key.possession = signer.sign_ed25519(&message);
    key.endorsement = endorse.map(|current| current.sign_ed25519(&message));
    let request = PrincipalKeyRequest {
        capability: Capability::embedded(principal, &["approve"]).expect("a registered op"),
        effective_date: DateDay::from_ymd(2026, 1, 1).expect("a civil date"),
        idempotency_key: format!("fixture-key-{}-{}", principal.0, key.generation).into_bytes(),
        description: Erasable::seal(
            &"principal key".to_string(),
            None,
            &book.seal_key,
            [0x6b; 32],
            [0x6c; 24],
        ),
        key,
        verifier,
    };
    register_principal_key(db, ctx, book, request).await
}

/// Record an approval as its principal does. A principal with no key first
/// submits it unsigned: any refusal about the approval itself comes back with
/// nothing written, and the one that must follow otherwise, FA-REF-205, is
/// answered by registering a key of the principal's own (one more commit) and
/// signing. Two principals never share a key here; a test about shared or
/// rotated keys calls [`register_key`] itself. With `proposal`, the whole
/// entry is approved and its scope admitted, not only its digest.
pub(crate) async fn approve<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: ApprovalRequest,
    proposal: Option<&EntryPayload>,
) -> Result<Result<Approved, Refusal>, KernelError> {
    let principal = req.capability.holder();
    // A key the test registered itself signs; otherwise the principal's own.
    let public_key = read_principal_keys(db, book, principal)?
        .last()
        .map_or_else(
            || domain_digest(b"fixture-principal-key", &[&principal.0.to_le_bytes()]),
            |current| current.key.public_key,
        );
    approve_by(
        db,
        ctx,
        book,
        req,
        proposal,
        &FixtureKey(public_key),
        &FixtureVerifier,
    )
    .await
}

/// [`approve`] with the caller's `signer`, which `verifier` checks. It is
/// registered as the principal's first key when the principal has none.
pub(crate) async fn approve_by<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: ApprovalRequest,
    proposal: Option<&EntryPayload>,
    signer: &dyn PrincipalSigner,
    verifier: &'static dyn SignatureVerifier,
) -> Result<Result<Approved, Refusal>, KernelError> {
    let principal = req.capability.holder();
    if read_principal_keys(db, book, principal)?.is_empty() {
        let refused = submit(db, ctx, book, req.clone(), proposal, None)
            .await?
            .expect_err("a principal with no signing key recorded an approval");
        if refused.code != code::APPROVAL_SIGNATURE {
            return Ok(Err(refused));
        }
        if let Err(refused) =
            register_signer(db, ctx, book, principal, signer, None, verifier).await?
        {
            return Ok(Err(refused));
        }
    }
    let chain = read_principal_keys(db, book, principal)?;
    let current = &chain.last().expect("a registered key").key;
    // A capability that cannot approve has no body to sign; the kernel
    // refuses the unsigned request with its own reason.
    let signed = Approval::by(
        &req.capability,
        Op::Approve,
        book.book_id,
        req.approved_proposal_digest,
        security_policy_epoch(db)?,
        req.role,
    )
    .expect("an encodable capability")
    .ok()
    .map(|body| SignedBy {
        signature: PrincipalSignature {
            scheme: SCHEME_ED25519,
            generation: current.generation,
            key_id: current.key_id(),
            bytes: signer.sign_ed25519(&approval_message(
                &body.digest().expect("an encodable approval"),
            )),
        },
        verifier,
    });
    submit(db, ctx, book, req, proposal, signed).await
}

async fn submit<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: ApprovalRequest,
    proposal: Option<&EntryPayload>,
    signed: Option<SignedBy>,
) -> Result<Result<Approved, Refusal>, KernelError> {
    match proposal {
        Some(proposal) => {
            record_signed_approval_for(db, ctx, book, req.capability, proposal, req.role, signed)
                .await
        }
        None => record_signed_approval(db, ctx, book, req, signed).await,
    }
}
