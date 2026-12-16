//! Deterministic SHA-256 manifests, Ed25519 signing, and verification.

pub mod manifest;
pub mod provenance;

pub use manifest::{
    build_manifest, canonical_manifest_bytes, generate_keypair, load_public_key, load_signing_key,
    save_private_key, save_public_key, sign_manifest, verify_directory, verify_manifest_bytes,
    write_manifest, write_signature, KeyMaterial,
};
pub use provenance::{
    canonical_statement_bytes, create_statement, read_provenance, sign_statement,
    verify_provenance, write_provenance, InTotoStatement, ProvenanceEnvelope,
    ProvenanceVerification, PROVENANCE_FILE,
};
