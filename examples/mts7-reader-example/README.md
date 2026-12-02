# MTS7-reader-example
Reads MTS7 card via a Java's smartcardio.

The tests here are examples of how to read and verify a card: `SabotagedCardTest` with an emulated card, which needs no card reader, and `CardReadingFullSuiteIntegrationTest` with a real card in a card reader.

## Sabotaged cards

`SabotagedCardTest` reads cards which sabotage the reading, or which are forged or cloned, and checks who is blamed. It needs no card reader, so it is run by the build.

The card is an `EmulatedCard` (in the `test` module, package `no.entur.abt.bob.mts7.test.emulator`). It has keys of its own: its certificate is issued by a `TestIssuer`, whose public key the test gives to the verifier as a root key, and it signs whatever challenge it gets. Left alone, it is a valid card.

A card is built in two steps. First its resources: its key pair, its certificate, its application-related data, and how long its responses are. Then the card, with a handler for each command which a reader sends. A handler which is not given does what a valid card does; a sabotage is another implementation of that handler. A handler which needs something of the card, such as its key, gets the resources when it is created:

```java
CardResources resources = CardResources.newBuilder(issuer).build();

// a card which stops responding when it is asked to sign
EmulatedCard lost = EmulatedCard.newBuilder(resources)
        .withInternalAuthenticate(new LostInternalAuthenticate())
        .build();

// a card which signs with another private key than the one for its certificate
EmulatedCard cloned = EmulatedCard.newBuilder(resources)
        .withInternalAuthenticate(new ClonedInternalAuthenticate(resources))
        .build();
```

A handler may keep track of what it has been asked, so a handler is for one card.

Each card is read in both of the ways which the library offers: on the backend, where everything is read first and then verified (`VerifyMts7CardFactory`), and on the device, where the card is verified while it is read (`InFlightMts7CardFactory`). The outcome is the same on both, unless the table says otherwise.

Every exception below, except the `IOException`, is an `InvalidCardMts7Exception`: the card is to blame, never the reader or the verifier. A card which stops responding gives an `IOException`, as the reader cannot tell it from a card which was taken away.

No card keeps the reader busy for ever: the reader stops asking a card which never finishes its response, and the test checks the number of commands of every case.

### SELECT of the application

| Handler | What the card does | Outcome |
| --- | --- | --- |
| `FileManagementDataSelectApplication` (the default) | Returns the File Management Data, with its application-related data | Verified |
| `EmptySelectApplication` | Returns nothing but success, which MTS7 allows; the reader asks for the application-related data | Verified |
| `MalformedSelectApplication` | Returns a response which is not well-formed; the reader asks for the application-related data, which makes up for it | Verified |
| `IncompleteSelectApplication` | Says that there is more, but never returns it; the reader asks for the application-related data, which makes up for it | Verified |
| `WithoutApplicationIdentifierSelectApplication` | Returns application-related data without an application identifier | `InvalidCardMts7Exception` |
| `WrongLeSelectApplication` | Asks for another Le, then rejects that length | `UnableToSelectApplicationException` |
| `EndlessSelectApplication` | Answers with nothing but that there is more, for as long as the reader asks | `UnableToSelectApplicationException`, after 256 GET RESPONSE commands |
| `LostSelectApplication` | Does not respond | `IOException` |

### GET DATA of the application-related data

The reader only sends this to a card which did not return the application-related data when the application was selected, so these cards also have `EmptySelectApplication`.

| Handler | What the card does | Outcome |
| --- | --- | --- |
| `ValidGetApplicationRelatedData` (the default) | Returns its application-related data | Verified |
| `WrongLengthGetApplicationRelatedData` | Rejects every length | `UnexpectedCardResponseException` |
| `IncompleteGetApplicationRelatedData` | Says that there is more, but never returns it | `UnexpectedCardResponseException` |
| `EndlessGetApplicationRelatedData` | Answers with nothing but that there is more, for as long as the reader asks | `UnexpectedCardResponseException`, after 256 GET RESPONSE commands |
| `LostGetApplicationRelatedData` | Does not respond | `IOException` |

### GET DATA of the MTB

The MTB is the certificate of the card.

| Handler | What the card does | Outcome |
| --- | --- | --- |
| `ValidGetMobileTicketBundle` (the default) | Returns its MTB, with response chaining if it does not fit in one response | Verified |
| `RetriedGetMobileTicketBundle` | Rejects the first length, then returns its MTB | Verified |
| `NullGetMobileTicketBundle` | Returns CBOR null | `InvalidCardMts7Exception` |
| `WrongLengthGetMobileTicketBundle` | Rejects every length | `UnexpectedCardResponseException` |
| `WrongLeGetMobileTicketBundle` | Asks for another Le, then rejects that length | `UnexpectedCardResponseException` |
| `IncompleteGetMobileTicketBundle` | Returns the first part and says that there is more, but never returns the rest | `UnexpectedCardResponseException` |
| `EndlessGetMobileTicketBundle` | Answers with nothing but that there is more, for as long as the reader asks | `UnexpectedCardResponseException`, after 256 GET RESPONSE commands |
| `LostGetMobileTicketBundle` | Does not respond | `IOException` |
| `LostInTheMiddleGetMobileTicketBundle` | Returns a part of its MTB, then stops responding | `IOException` |
| `ChangingGetMobileTicketBundle` | Returns its own MTB the first time it is read, and a forged one after that | Verified the first time, then `TrustChainInvalidCardMts7Exception` |

### INTERNAL AUTHENTICATE

The card signs the challenge of the reader.

| Handler | What the card does | Outcome |
| --- | --- | --- |
| `SigningInternalAuthenticate` (the default) | Signs the challenge with its private key | Verified |
| `RetriedInternalAuthenticate` | Asks for another Le, then signs | Verified |
| `ClonedInternalAuthenticate` | Signs with another private key than the one for its certificate, as a clone | `KeyPairInvalidCardMts7Exception` |
| `ReplayedInternalAuthenticate` | Answers every challenge with the signature of the first one | Verified the first time, then `KeyPairInvalidCardMts7Exception` |
| `EmptyInternalAuthenticate` | Says success, but returns no signature | `KeyPairInvalidCardMts7Exception` |
| `WrongLengthInternalAuthenticate` | Rejects every length | `UnexpectedCardResponseException` |
| `WrongLeInternalAuthenticate` | Asks for another Le, then rejects that length | `UnexpectedCardResponseException` |
| `AlwaysWrongLeInternalAuthenticate` | Asks for another Le every time | `UnexpectedCardResponseException` |
| `IncompleteInternalAuthenticate` | Says that there is more, but never returns it | `UnexpectedCardResponseException` |
| `IncompleteAskingForLeInternalAuthenticate` | Says that there is more, asks for another Le, then rejects that length | `UnexpectedCardResponseException` |
| `EndlessInternalAuthenticate` | Answers with nothing but that there is more, for as long as the reader asks | `UnexpectedCardResponseException`, after 256 GET RESPONSE commands |
| `LostInternalAuthenticate` | Does not respond | `IOException` |

### The certificate

What is wrong with the certificate is not a handler, but among the resources: an option of `CardResources.newBuilder(issuer)`. These cards answer every command as a valid card does. A certificate which was changed after it was signed is made by giving the handler which returns the MTB other bytes: `new ValidGetMobileTicketBundle(resources, mtb)`.

| How | The certificate | Outcome |
| --- | --- | --- |
| `withSigner(issuer.impostor())` | Signed by someone else than the issuer which it names | `TrustChainInvalidCardMts7Exception` |
| `new ValidGetMobileTicketBundle(resources, mtb)` | Changed after it was signed | `TrustChainInvalidCardMts7Exception` |
| `new ValidGetMobileTicketBundle(resources, mtb)` | An element encoded with a longer length than needed: valid CBOR, but what the issuer signed cannot be reproduced. Anyone can encode a certificate like that | `UnsupportedElementEncodingMts7Exception` |
| `new ValidGetMobileTicketBundle(resources, mtb)` | Another major version (`v`) than 1, or none. The issuer signature does not cover `v`, so it can be changed in the certificate of a valid card | `InvalidCardMts7Exception` |
| `withKeyId(..)` | Names a key which the verifier has not heard of | `UnknownIssuerKeyInvalidCardMts7Exception` |
| `withIssuerId(..)` | Names an issuer which the verifier has not heard of | `UnknownIssuerKeyInvalidCardMts7Exception` |
| `withHeaderReplacement("ES256", "HS256")` | Signed by the issuer, with an `alg` which MTS1 does not have | `InvalidCardMts7Exception` |
| `withHeaderReplacement("ciidb10", "ciidb1x")` | Signed by the issuer, with an issuer id which is not a number | `InvalidCardMts7Exception` |
| `withHeaderReplacement("P-256", "P-384")` | Signed by the issuer, with a curve which MTS7 does not have | `NonCompliantIccKeyInvalidCardMts7Exception` |
| `withHeaderReplacement("cktybEC", "cktybXX")` | Signed by the issuer, with a key type which MTS7 does not have | `NonCompliantIccKeyInvalidCardMts7Exception` |

### A card which is not valid, and stops responding

Here the backend and the device differ. The device has verified what it has read when the card stops responding, so the card is to blame for that, with the `IOException` suppressed. The backend verifies nothing of a card which was not completely read.

| The card | Backend | Device |
| --- | --- | --- |
| Forged (`withSigner(issuer.impostor())`), and `LostInternalAuthenticate` | `IOException` | `TrustChainInvalidCardMts7Exception` |
| Unknown issuer, and `LostInternalAuthenticate` | `IOException` | `UnknownIssuerKeyInvalidCardMts7Exception` |
| `WithoutApplicationIdentifierSelectApplication`, and `LostInternalAuthenticate` | `IOException` | `InvalidCardMts7Exception` |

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

These all come from the verifier, for the card as it is: the certificate of the card is checked against root keys which are missing, wrong, or cannot be used (door 2). Nothing which was read from the card is changed. A card which is itself not valid (forged, cloned, malformed, not completely read, or one which tries to get the reader blamed) cannot be made from a genuine card. The unit tests have test vectors for those.

On the device, a problem with the verifier comes as an `ExecutionException` with the exception below as its cause.

The results are those of the default `UnknownIssuerKeyPolicy`. The tests also check the other policies: `blameCard()` and `blameKeys()`.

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
