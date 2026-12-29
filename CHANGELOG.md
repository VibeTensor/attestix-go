# Changelog

## [0.4.5] - RELEASE_DATE

### Security

- Ed25519 verification now follows the strict policy shared by all Attestix SDKs, and `DecodeDidKey` refuses small-order and non-canonical keys.

## [0.4.4] - 2026-12-28

### Verification

- `VerifyDelegationChain`: every token above the parent, up to the root, must
  narrow the capabilities of its child. Before, only the given pair was
  compared. It still checks no time claim; use `VerifyChainFull` for that.
- `VerifyChainFull`: reject a token whose `nbf` is more than 60 s
  (`ClockToleranceSeconds`) later than `now`. The same tolerance is used by
  every not-before check; `exp` has none.
- Credentials: reject an `issuanceDate` or `validFrom` more than 60 s later
  than the verification time. `CredentialResult` gains `NotBefore`, and
  `Verify()` requires it. A malformed date is an error, as for
  `expirationDate`.

## [0.4.3] - 2026-12-27

### Verification

- Delegation chains: reject a child whose `delegator` is not the audience of its
  parent, at every link of the proof chain.
- Delegation chains: reject a parent token that is not in the child's `prf`.
- Both cases are returned as errors. `DelegationClaims` gains `Delegator`.
- Tokens: accept a fractional `exp`, `iat` or `nbf`, treat an `exp` of zero as
  expired, and match claim names exactly. A key of the wrong length is an error
  instead of a panic.
- Tokens and credentials: reject JSON that repeats a key or nests more than 127
  levels deep.

## [0.4.2] - 2026-10-12

Includes the verification fixes merged after v0.4.1.

### Verification

- Resolve document keys from the signed issuer; reject conflicting or malformed
  verification-method metadata in document-resolution mode.
- Reject malformed present expiry values, invalid pinned key lengths, trailing
  JSON content, normalized-key collisions, and unsupported float magnitudes.
- Update golang.org/x/text to 0.41.0 and require Go 1.25 or later.

### Documentation

- Explain pinned-key trust, offline revocation limits, canonical number limits,
  and the different guarantees of token, pair, and recursive delegation APIs.
- Replace an old-tag installation example with explicit reviewed-version
  selection and document the current development checks.
