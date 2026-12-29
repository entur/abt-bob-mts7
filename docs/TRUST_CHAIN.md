# Trust chain

How a card is verified, drawn as boxes in boxes. The chain has only two certificates: the root (the public key of the card issuer) and the card certificate on the chip. Each box sits inside the box whose key sealed its door, and a door only opens if its seal verifies with the public key found in the box you are leaving.

![The MTS7 trust chain: the root certificate, the card certificate on the chip and the live signature, as three nested boxes with doors 1 to 3](trust-chain.svg)

For a step-by-step version, which also shows an edited and a cloned card, see the [interactive trust chain](https://entur.github.io/abt-bob-mts7/trust-chain.html) (served by GitHub Pages from [trust-chain.html](trust-chain.html)).

## The boxes

| Box | In the specifications | In this library | Where it comes from |
| --- | --- | --- | --- |
| Root certificate | Issuer public key, a JWK in `mtbPublicKeys` of the Participant Metadata Set (MTS4) | `IssuerPublicKey`, looked up in `ParticipantPublicKeys` by `iid` and `kid` | Fetched ahead of time, never from the card |
| Card certificate | ID MTB (MTS1) in the Cardholder certificates data object, tag `7F21` (MTS7) | `MobileTicketBundle`, its `tpk` becomes the `IccPublicKey` | `GET NEXT DATA` |
| Live tap | Response to `INTERNAL AUTHENTICATE` | Verified by `IccPublicKey.verify(..)` | Signed by the card on every read |

## The doors

 1. **Into the root.** The public key of the issuer is already on the terminal (or server). A card cannot bring its own root.
 2. **Root OUT, card certificate IN: integrity.** The issuer signed the card certificate, with the algorithm named by `alg` in the header: ES256, or the fallback RS256 (MTS1, section 2.4). `alg` is only about the issuer signature. A card whose `alg` is missing or not one of these two is malformed, and rejected by all factories and processors before the issuer key is looked up; one whose `alg` does not match the issuer key is rejected here, before the signature is verified. So is one whose issuer key is for tickets only (the signature constraint `bob_sc` is `ticket`, MTS4 section 2.1): the card certificate is an ID MTB, which such a key is not to sign, however valid the signature is. The algorithm of the card itself follows from the type of its public key `tpk` (EC with P-256, or RSA). The signed data is verified as it is encoded on the card, as the issuer may use another CBOR representation than the recommended one (MTS1, section 2.3). `IccPublicKeyBuilder` verifies the issuer signature first and only then creates the public key of the card from `tpk`, so the key of the card is only trusted if the issuer signed it. Reported by `Mts7Card.isVerifiedTrustChain()`.
 3. **Card certificate OUT, live tap IN: authenticity.** The terminal sends a 32-byte challenge with `INTERNAL AUTHENTICATE`, which MTS7 requires to be a SHA-256 hash (section 4.1.4; this library uses random bytes, MTS7 suggests a hash of the time, the terminal ID and so on); a challenge of another length is the fault of the reader. The card signs it with its private key, which cannot be read out of the chip, and the signature is verified with the public key of the card, which is first checked to be as MTS7 specifies it (section 2.1): EC with P-256, or RSA with a modulus of 2048 bits. Reported by `Mts7Card.isVerifiedPrivateKeyPresent()`.

## What each factory catches

| Card | `VerifyMts7CardFactory` (doors 2 and 3) | `VerifyKeyPairMts7CardFactory` (door 3 only) |
| --- | --- | --- |
| Genuine | accepted | accepted |
| Edited certificate: the public key of the card swapped for one of the attacker's, on the attacker's chip | rejected at door 2 | **accepted**, as the chip of the attacker has the private key for the swapped `tpk` |
| Cloned card: an exact copy of the certificate, without the private key | rejected at door 3 | rejected |
| Card from an unknown issuer | rejected, there is no issuer public key; an `UnknownIssuerKeyPolicy` decides whether the card or the issuer keys are to blame (accepted at door 3 alone with `withTrustUnknownRootKeys(true)`) | accepted |

`VerifyMts7CardFactory` and `VerifyTrustChainMts7ProcessorFactory` can be built with `newBuilder().withTrustUnknownRootKeys(true)`, for when the issuer public keys are known to be incomplete. A card whose root key (by `iid` and `kid`) is not among the issuer public keys is then checked at door 3 only, like `VerifyKeyPairMts7CardFactory` does, and accepted with `isVerifiedTrustChain()` false. A card whose root key is known must still pass both doors, so an edited certificate of a known issuer is still rejected, but an attacker can claim an issuer or `kid` which is not in the set: such a card has the same strength as with `VerifyKeyPairMts7CardFactory`.

The same goes for `VerifyTrustChainMts7ProcessorFactory` and `VerifyKeyPairMts7ProcessorFactory` in `reader`. A card which fails at door 2 is rejected with `TrustChainInvalidCardMts7Exception`: the issuer signature is not valid, or its algorithm does not match the issuer key, or, as the subclass `UnknownIssuerKeyInvalidCardMts7Exception`, the issuer key is unknown and the `UnknownIssuerKeyPolicy` blames the card rather than the issuer keys, which may be out of date (then `OutdatedIssuerKeysException`). A card which fails at door 3 is rejected with `KeyPairInvalidCardMts7Exception`, or `NonCompliantIccKeyInvalidCardMts7Exception` if its public key is not as MTS7 specifies it. All of these are subclasses of `InvalidCardMts7Exception`, which is only for problems on the card side. If the issuer key is known but cannot be used (its type is not supported, or the security provider does not accept it), that is a problem with the verifier, not the card's: `UnableToConstructIssuerKeyException`, a `VerifierMts7Exception`. A problem with the reader which read the card, such as a challenge which is not 32 bytes, is a `ReaderMts7Exception`. A card is checked at the doors before a problem with the reader is reported which does not stop them, such as missing application-related data, so that a card which fails at a door is to blame for that, whatever else it did. See [Who is to blame](WHO_IS_TO_BLAME.md) for every problem.

## What identifies a verified card

Only what is in the card certificate is covered by the issuer signature: the issuer (`iid`), its key (`kid`) and the public key of the card (`tpk`). So a verified card is identified by its **thumbprint** (`Mts7Card.getThumbprint()`), which is made from `tpk`.

The application identifier, with the participant identifier and the serial (MTS7, section 3.1.2), is not: the card returns it as it is, in the application-related data (`6E`), and no signature covers it. Whoever is between the card and the verifier can change it, also for a genuine card, and the doors still open.

 * The participant identifier must be the issuer of the certificate (`iid`), which all factories and processors check: a card which says that it is of another participant is rejected with `InvalidCardMts7Exception`. With the trust chain verified, `Mts7Card.getParticipantIdentifier()` is thus the issuer which signed the certificate.
 * The serial cannot be checked against anything. Do not use `Mts7Card.getSerial()` alone to tell cards apart, or to look up what a card is worth: use the thumbprint, and treat the serial as a label, as the number printed on the card is.

## The challenge is up to the reader

Door 3 shows that the card has its private key **now** only if the challenge was made for this read: 32 bytes which nobody could know beforehand, and which are not used again. That is up to the reader. `Mts7ApduExchangesFactory` and the processors in `reader` make a new challenge for each read, with `SecureRandom` unless another `Random` is given; give it one only for tests.

A verifier which is handed the exchanges (`VerifyMts7CardFactory.create(Mts7ApduExchanges)`, or the payloads) sees a challenge and a signature, and cannot tell who chose the challenge, or when. It verifies that they belong together, and nothing more. So the verifier relies on the reader:

 * **Replay.** The exchanges of a genuine card, once recorded, verify again every time they are sent. Whoever has them, such as an app which has read the card once, or someone listening between the reader and the backend, has a card which verifies without the card being there.
 * **A challenge which was not chosen by the reader.** For a card with an EC key, a challenge and a signature which belong together can be made from the public key alone, which is in the certificate, when the challenge may be anything: the card signs the 32 bytes as they are, they are not hashed first. So exchanges which nobody read from a card can verify.

Neither is possible when the reader is trusted and makes the challenge as above. If the reader is not trusted, as an app on a phone which sends exchanges to a backend, the backend must know the challenge of each read by other means: make it on the backend, hand it to the reader, and compare it with the challenge of INTERNAL AUTHENTICATE in the exchanges (its 32 bytes of data; it is not the last command when the card is read in bulk) before the card is accepted, and accept each challenge once. This library does not do that.

## Revoked cards

MTS7 (appendix A) has the terminal check the token identifier of a card against revocation information. None of MTS1, MTS4, MTS7 and MTS8 says where that information comes from or what it looks like, so it is given to this library by whoever uses it, as a `RevokedCards`:

```java
VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
	.withParticipantPublicKeys(keys)
	.withRevokedCards(thumbprint -> revoked.contains(Base64.getUrlEncoder().withoutPadding().encodeToString(thumbprint)))
	.build();
```

The token identifier is the thumbprint of the public key of the card (MTS1, section 2.4), 16 bytes. A card which is revoked is rejected with `RevokedCardInvalidCardMts7Exception` (the card is to blame), after the issuer signature of its certificate is verified. `VerifyTrustChainMts7ProcessorFactory` and `UpdatableVerifyMts7CardFactorySupplier` have the same option on their builders. A factory cannot be built without it. If there is no revocation information, or something else checks it, say so with `RevokedCards.notChecked()`: a card which its issuer has revoked is then accepted.

The factories which verify the key pair only (`VerifyKeyPairMts7CardFactory`, `VerifyKeyPairMts7ProcessorFactory`) take a `RevokedCards` in their constructors. They do not verify the certificate of the card, so there the token identifier is the one which the card states: a card which has the private key of a revoked card is rejected, as it is that card or a copy of it, but nothing says who issued it.

`RevokedCards` is asked for every card, while the card is on the reader, so it answers from what it has at hand, and is thread safe.

## Validity period

MTS1 (section 2.4) says that a validator MUST reject a card after `exp` and before `nbf`, in the Issuer Signature Protected Header. Such a card is rejected with `ValidityPeriodInvalidCardMts7Exception` (the card is to blame), after the issuer signature of its certificate is verified, and before its own signature is. The time is that of the machine which verifies the card, so its clock must be right. A certificate which does not have `exp` does not expire. A card whose `exp` or `nbf` is not a timestamp as in MTS8 (section 2.2) is rejected with `InvalidCardMts7Exception`.

`LenientMts7CardFactory` does not verify anything, and does not check this either: use `Mts7Card.isCertificateValidAt(Instant)`.

## Sources

 * [MTS7 Travel card application v1.1.0](https://bitbucket.org/samtrafiken/bob-mts-7-travel-card-application)
 * [MTS1 Mobile ticket format](https://bitbucket.org/samtrafiken/bob-mts-1-mobile-ticket-format)
 * [MTS4 Coordination and key management v1.3.1](https://bitbucket.org/samtrafiken/bob-mts-4-coordination-and-key-management)
