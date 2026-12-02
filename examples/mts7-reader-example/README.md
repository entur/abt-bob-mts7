# MTS7-reader-example
Reads MTS7 card via a Java's smartcardio.

## The full suite for a real card

`CardReadingFullSuiteIntegrationTest` reads a card in a card reader (PC/SC) in every way the library offers. It verifies the card with and without root keys, which are the issuer public keys in the participant metadata. With root keys, the trust chain is verified (door 2) as well as the key pair (door 3). Without them, only the key pair is.

The cases are split into positive and negative ones. Each is either with a root key which is known, without one, or checks just the card: that it has the private key for the public key in its certificate (door 3), which needs no root key. The backend reads everything and then verifies it; the device verifies while it reads, with `InFlightMts7CardFactory`.

### Positive cases

With a known root key, the trust chain is verified as well as the key pair:

| Test, and what verifies it | Root key | Result |
| --- | --- | --- |
| `backendWithRootKeysFromSignedParticipantMetadata`<br>Backend: `VerifyMts7CardFactory` | From the participant metadata signed by Samtrafiken, verified with `samtrafiken-prod.json` | Key pair and trust chain verified |
| `backendWithRootKeysFromUnsignedParticipantMetadata`<br>Backend: `VerifyMts7CardFactory` | From `participantMetadata.json` as it is | Key pair and trust chain verified |
| `backendWithSuppliers`<br>Backend: `UpdatableVerifyMts7CardFactorySupplier` after its first update, and `DefaultVerifyMts7CardFactorySupplier` | Signed | Key pair and trust chain verified |
| `deviceWithRootKeys`<br>Device: `VerifyTrustChainMts7ProcessorFactory` | Signed, and unsigned | Key pair and trust chain verified |
| `deviceAndBackendAgree`<br>Device, then the backend on what the device read | Signed | Both verified, with the same thumbprint, serial and participant |
| `selectApplicationSentFirst`<br>Backend and device, with SELECT sent before and its response handed over | Signed | Key pair and trust chain verified |
| `processorFedByTheApplication`<br>A `VerifyTrustChainMts7ProcessorFactory` processor, given what the application read | Signed | Key pair and trust chain verified |

Without a known root key, when unknown root keys are trusted:

| Test, and what verifies it | Root key | Result |
| --- | --- | --- |
| `backendWithoutRootKeys`<br>Backend: `VerifyMts7CardFactory` trusting unknown root keys | None | Key pair verified, not the trust chain |
| `deviceWithoutRootKeys`<br>Device: `VerifyTrustChainMts7ProcessorFactory` trusting unknown root keys | None | Key pair verified, not the trust chain |

Just the card:

| Test, and what verifies it | Root key | Result |
| --- | --- | --- |
| `backendWithoutRootKeys`<br>Backend: `VerifyKeyPairMts7CardFactory` | Not used | Key pair verified, not the trust chain |
| `deviceWithoutRootKeys`<br>Device: `VerifyKeyPairMts7ProcessorFactory` | Not used | Key pair verified, not the trust chain |
| `processorFedByTheApplication`<br>A `VerifyKeyPairMts7ProcessorFactory` processor, given what the application read | Not used | Key pair verified, not the trust chain |
| `backendLenient`<br>Backend: `LenientMts7CardFactory`, which verifies nothing | Not used | The details of the card |

### Negative cases

These are the ones which a genuine card allows. A card which is itself not valid (forged, malformed, or one which tries to get the reader blamed) cannot be made from a genuine card. The unit tests have test vectors for those.

On the device, a problem with the verifier comes as an `ExecutionException` with the exception below as its cause.

The results are those of the default `UnknownIssuerKeyPolicy`. The tests also check the other policies: `blameCard()` and `blameKeys()`.

#### The certificate

The certificate of the card is checked against the root keys (door 2). These cases need a verifier which checks the trust chain, so there are none for just the card.

| Test, and what verifies it | Root key | Case | To blame | Exception |
| --- | --- | --- | --- | --- |
| `backendWithAnotherRootKey`<br>Backend: `VerifyMts7CardFactory` | Known | The key id is known, but the key is not the issuer's, so the issuer signature does not verify; see below | Card | `TrustChainInvalidCardMts7Exception` |
| `deviceWithAnotherRootKey`<br>Device: `VerifyTrustChainMts7ProcessorFactory` | Known | The key id is known, but the key is not the issuer's, so the issuer signature does not verify; see below | Card | `TrustChainInvalidCardMts7Exception` |
| `backendWithRootKeyWhichCannotBeUsed`<br>Backend: `VerifyMts7CardFactory` | Known | The root key is of a type which MTS1 does not have | Verifier | `UnableToConstructIssuerKeyException` |
| `deviceWithRootKeyWhichCannotBeUsed`<br>Device: `VerifyTrustChainMts7ProcessorFactory` | Known | The root key is of a type which MTS1 does not have | Verifier | `UnableToConstructIssuerKeyException` |
| `backendWithRootKeysWithoutTheOneOfTheCard`<br>Backend: `VerifyMts7CardFactory` | Not known | Root keys are loaded, but not the one of the card | Card | `UnknownIssuerKeyInvalidCardMts7Exception` |
| `deviceWithRootKeysWithoutTheOneOfTheCard`<br>Device: `VerifyTrustChainMts7ProcessorFactory` | Not known | Root keys are loaded, but not the one of the card | Card | `UnknownIssuerKeyInvalidCardMts7Exception` |
| `backendWithUnknownRootKey`<br>Backend: `VerifyMts7CardFactory` | Not known | No root keys are loaded at all | Verifier | `OutdatedIssuerKeysException` |
| `deviceWithUnknownRootKey`<br>Device: `VerifyTrustChainMts7ProcessorFactory` | Not known | No root keys are loaded at all | Verifier | `OutdatedIssuerKeysException` |
| `backendWithSuppliers`<br>Backend: `UpdatableVerifyMts7CardFactorySupplier` | Not known | No participant metadata is loaded yet | Verifier | `OutdatedIssuerKeysException` |

For `backendWithAnotherRootKey` and `deviceWithAnotherRootKey`, the test first reads which issuer (`iid`) and key id (`kid`) the certificate of the card names. It then gives the verifier root keys where that key id belongs to a key pair which the test has just generated, not to the real key of the issuer. So the verifier finds a root key for the card, but the issuer signature on the certificate of the card was not made with it, and does not verify. This is what a forged card looks like to a verifier with the right keys: a certificate which names a real issuer key, but which that issuer did not sign. A genuine card cannot be made to carry a forged certificate, so the test swaps the key on the side of the verifier instead.

#### The signed challenge

The signature of the card on the challenge is checked against the public key in its certificate (door 3). The root key does not matter for the result, so each case is the same with a known root key and for just the card.

| Test, and what verifies it | Root key | Case | To blame | Exception |
| --- | --- | --- | --- | --- |
| `backendWithSignatureOfAnotherChallenge`<br>Backend: `VerifyMts7CardFactory` | Known | Another challenge than the one the card signed, as for a clone | Card | `KeyPairInvalidCardMts7Exception` |
| `backendWithSignatureOfAnotherChallenge`<br>Backend: `VerifyKeyPairMts7CardFactory` | Not used: just the card | Another challenge than the one the card signed, as for a clone | Card | `KeyPairInvalidCardMts7Exception` |
| `processorFedByTheApplication`<br>A `VerifyTrustChainMts7ProcessorFactory` processor | Known | Another challenge than the one the card signed | Card | `KeyPairInvalidCardMts7Exception` |
| `processorFedByTheApplication`<br>A `VerifyKeyPairMts7ProcessorFactory` processor | Not used: just the card | Another challenge than the one the card signed | Card | `KeyPairInvalidCardMts7Exception` |
| `backendWithCardNotCompletelyRead`<br>Backend: `VerifyMts7CardFactory` | Known | No signature from the card | Reader | `MissingCardCommandsException` |
| `backendWithCardNotCompletelyRead`<br>Backend: `VerifyKeyPairMts7CardFactory` | Not used: just the card | No signature from the card | Reader | `MissingCardCommandsException` |
| `processorFedByTheApplication`<br>A `VerifyTrustChainMts7ProcessorFactory` processor | Known | No signature from the card | Reader | `MissingCardCommandsException` |
| `processorFedByTheApplication`<br>A `VerifyKeyPairMts7ProcessorFactory` processor | Not used: just the card | No signature from the card | Reader | `MissingCardCommandsException` |

### Running

Put the card on the reader and leave it there: every test reads it again. Each read has the card sign a challenge, which counts up its signature counter. Without a reader with a card, the tests are skipped. The PC/SC daemon (`pcscd`) must be running.

The test is not run by the build, as its name ends with `IntegrationTest`. Run it from the IDE, or with:

```
mvn -pl examples/mts7-reader-example -am test -Dtest=CardReadingFullSuiteIntegrationTest -Dsurefire.failIfNoSpecifiedTests=false
```

System properties:

| Property | |
| --- | --- |
| `mts7.card.timeout` | How long to wait for a card, in milliseconds (default 10000) |
| `mts7.participantMetadataJws` | A file with the signed participant metadata (JWS), instead of the bundled one |
| `mts7.print` | `true` to print the commands and responses |

### Participant metadata

The tests never download anything. They use the files in `src/test/resources`:

* `participantMetadataJws.json`: the participant metadata as signed by Samtrafiken on 2026-11-18. Its signatures are verified with `samtrafiken-prod.json`, the keys of Samtrafiken production (from [python-bobifi](https://github.com/bobcat-ticketing/python-bobifi/blob/main/bobifi/data/samtrafiken-prod.json)). Its validity period is logged, not checked, as a set expires a week after it is signed.
* `participantMetadata.json`: an older set, without the signature.

A card whose issuer key is newer than the set is not verified with root keys, and the test says so. Download a current set by hand:

```
curl -o /tmp/participantMetadataJws.json https://bobmetadata.samtrafiken.se/api/v2/participantMetadata
```

Then pass it with `-Dmts7.participantMetadataJws=/tmp/participantMetadataJws.json`, or replace the bundled file with it.
