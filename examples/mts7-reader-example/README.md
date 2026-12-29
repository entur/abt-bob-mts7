# MTS7-reader-example
Reads MTS7 card via a Java's smartcardio.

The tests here are examples of how to read and verify a card: the sabotaged card tests with an emulated card, which needs no card reader, and `CardReadingFullSuiteIntegrationTest` with a real card in a card reader.

## Sabotaged cards

These tests read cards which sabotage the reading, or which are forged or cloned, and check who is blamed. They need no card reader, so they are run by the build. There is a test class for each command, with a test for each thing which the card can do:

| Test class | The cards |
| --- | --- |
| `SabotagedSelectApplicationTest` | What the card does when the application is selected |
| `SabotagedGetApplicationRelatedDataTest` | What it does when it is asked for its application-related data |
| `SabotagedGetMobileTicketBundleTest` | What it does when it is asked for its MTB |
| `SabotagedInternalAuthenticateTest` | What it does when it is asked to sign |
| `InvalidCertificateTest` | What is wrong with its certificate |
| `InvalidCardWhichStopsRespondingTest` | A card which is not valid, and stops responding |

They share `AbstractSabotagedCardTest`, which has the issuer, the issuer keys of the verifier, and `EmulatedMts7CardVerifiers`, all the verifiers of the library: `VerifyMts7CardFactory` on the backend and `InFlightMts7CardFactory` on the device. A test builds a card and asserts with AssertJ how all of them judge it:

```java
EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
        .withInternalAuthenticate(authenticate -> authenticate.cloned())
        .build();

assertThat(card).isBlamedByAllWith(KeyPairInvalidCardMts7Exception.class, verifiers);
```

The card is read on the backend, and a copy of it, as it was built, on the device: a card keeps track of what it has been asked, also from one read to the next.

The card is an `EmulatedMts7Card` (in the `emulator` module, package `no.entur.abt.bob.mts7.emulator`). It has keys of its own: its certificate is issued by a `EmulatedMts7CardIssuer`, whose public key the test gives to the verifier as a root key, and it signs whatever challenge it gets. Left alone, it is a valid card.

The assertions are in the package `no.entur.abt.bob.mts7.emulator.assertions`: `EmulatedMts7CardAssertions` on an emulated card and on how reading it went, and `Mts7CardAssertions` on what a verifier returns. Reading a card needs `core` and `reader`, which the `emulator` module cannot depend on, so the test gives the assertions its `Mts7CardVerifiers`, as `EmulatedMts7CardVerifiers` are.

A card is built in one chain: first what it has (its key pair, its certificate, its application-related data, and how long its responses are), then what it does for each command which a reader sends, chosen from the known implementations. What is not chosen is what a valid card has and does:

```java
// a card which stops responding when it is asked to sign
EmulatedMts7Card lost = EmulatedMts7Card.newBuilder(issuer)
        .withInternalAuthenticate(authenticate -> authenticate.lost())
        .build();

// a card with a serial of its own, which does not return its application-related data when the
// application is selected, and which signs with another private key than the one for its certificate
EmulatedMts7Card cloned = EmulatedMts7Card.newBuilder(issuer)
        .withSerial(1234)
        .withSelectApplication(select -> select.empty())
        .withInternalAuthenticate(authenticate -> authenticate.cloned())
        .build();
```

What the card has comes first in the chain, as what it does for a command is made from it where it is chosen.

The issuer gives the issuer keys of a verifier, and the card reads itself as a reader does, with a random challenge, which gives what a device sends to a backend. The card factories verify that as it is:

```java
ParticipantPublicKeys keys = ParticipantPublicKeys.newBuilder().withParticipant(issuer.toParticipantMetadata()).build();

EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

Mts7Card verified = new VerifyMts7CardFactory(keys, RevokedCards.notChecked()).create(card.read());
```

The card says what a verifier is to find on it, so that a test need not have it as constants: `card.getResources().getParticipantId()`, `getSerial()` and `getThumbprint()`.

Keys and signatures are new for every run. For a card which is the same every time, so that a test which fails can be run again with the same bytes, give the issuer and the card a seeded source: `EmulatedMts7CardIssuer.ec(10, "10:1", EmulatedMts7CardIssuer.random(1))` and `withRandom(EmulatedMts7CardIssuer.random(2))`.

Each command has a builder with one method for each implementation: `SelectApplicationBuilder`, `GetApplicationRelatedDataBuilder`, `GetMobileTicketBundleBuilder` and `InternalAuthenticateBuilder`. The tables below give the method and the handler class which it chooses. Each builder also has:

* `statusWord(..)`: the card answers the command with any status word and nothing else, such as `0x6A88`,
* `withoutStatusWord()`: the card answers with a single byte, which is too short to be a status word,
* `response(..)`: the card answers with a response which is given, for whatever the other choices do not have,
* `endless(dataLength)`: as `endless()`, with some data each time,
* `inParts(length)`: the card returns its response in parts, with response chaining, whatever else is chosen,
* `handler(..)`: a handler of your own.

`InternalAuthenticateBuilder` has `exactLe()` too, for a card which only signs when it is asked for exactly the length of its signature.

Each card is read in both of the ways which the library offers: on the backend, where everything is read first and then verified (`VerifyMts7CardFactory`), and on the device, where the card is verified while it is read (`InFlightMts7CardFactory`). The outcome is the same on both, unless the table says otherwise.

Every exception below, except the `IOException`, is an `InvalidCardMts7Exception`: the card is to blame, never the reader or the verifier. A card which stops responding gives an `IOException`, as the reader cannot tell it from a card which was taken away.

No card keeps the reader busy for ever: the reader stops asking a card which never finishes its response, and the tests check the number of commands of every read.

### SELECT of the application

| Method | Handler | What the card does | Outcome |
| --- | --- | --- | --- |
| `fileManagementData()` | `FileManagementDataSelectApplication` (the default) | Returns the File Management Data, with its application-related data | Verified |
| `empty()` | `EmptySelectApplication` | Returns nothing but success, which MTS7 allows; the reader asks for the application-related data | Verified |
| `malformed()` | `MalformedSelectApplication` | Returns a response which is not well-formed; the reader asks for the application-related data, which makes up for it | Verified |
| `incomplete()` | `IncompleteSelectApplication` | Says that there is more, but never returns it; the reader asks for the application-related data, which makes up for it | Verified |
| `withoutApplicationIdentifier()` | `WithoutApplicationIdentifierSelectApplication` | Returns application-related data without an application identifier | `InvalidCardMts7Exception` |
| `wrongLe()` | `WrongLeSelectApplication` | Asks for another Le, then rejects that length | `UnableToSelectApplicationException` |
| `endless()` | `EndlessSelectApplication` | Answers with nothing but that there is more, for as long as the reader asks | `UnableToSelectApplicationException`, after 256 GET RESPONSE commands |
| `lost()` | `LostSelectApplication` | Does not respond | `IOException` |

### GET DATA of the application-related data

The reader only sends this to a card which did not return the application-related data when the application was selected, so these cards also have `empty()` for SELECT.

| Method | Handler | What the card does | Outcome |
| --- | --- | --- | --- |
| `valid()` | `ValidGetApplicationRelatedData` (the default) | Returns its application-related data | Verified |
| `wrongLength()` | `WrongLengthGetApplicationRelatedData` | Rejects every length | `UnexpectedCardResponseException` |
| `incomplete()` | `IncompleteGetApplicationRelatedData` | Says that there is more, but never returns it | `UnexpectedCardResponseException` |
| `endless()` | `EndlessGetApplicationRelatedData` | Answers with nothing but that there is more, for as long as the reader asks | `UnexpectedCardResponseException`, after 256 GET RESPONSE commands |
| `lost()` | `LostGetApplicationRelatedData` | Does not respond | `IOException` |

### GET DATA of the MTB

The MTB is the certificate of the card.

| Method | Handler | What the card does | Outcome |
| --- | --- | --- | --- |
| `valid()` | `ValidGetMobileTicketBundle` (the default) | Returns its MTB, with response chaining if it does not fit in one response | Verified |
| `retried()` | `RetriedGetMobileTicketBundle` | Rejects the first length, then returns its MTB | Verified |
| `nullBundle()` | `NullGetMobileTicketBundle` | Returns CBOR null | `InvalidCardMts7Exception` |
| `wrongLength()` | `WrongLengthGetMobileTicketBundle` | Rejects every length | `UnexpectedCardResponseException` |
| `wrongLe()` | `WrongLeGetMobileTicketBundle` | Asks for another Le, then rejects that length | `UnexpectedCardResponseException` |
| `incomplete(length)` | `IncompleteGetMobileTicketBundle` | Returns the first part and says that there is more, but never returns the rest | `UnexpectedCardResponseException` |
| `endless()` | `EndlessGetMobileTicketBundle` | Answers with nothing but that there is more, for as long as the reader asks | `UnexpectedCardResponseException`, after 256 GET RESPONSE commands |
| `lost()` | `LostGetMobileTicketBundle` | Does not respond | `IOException` |
| `lostInTheMiddle(lostAt)` | `LostInTheMiddleGetMobileTicketBundle` | Returns a part of its MTB, then stops responding | `IOException` |
| `changing(later)` | `ChangingGetMobileTicketBundle` | Returns its own MTB the first time it is read, and a forged one after that | Verified the first time, then `TrustChainInvalidCardMts7Exception` |

### INTERNAL AUTHENTICATE

The card signs the challenge of the reader.

| Method | Handler | What the card does | Outcome |
| --- | --- | --- | --- |
| `signing()` | `SigningInternalAuthenticate` (the default) | Signs the challenge with its private key | Verified |
| `retried()` | `RetriedInternalAuthenticate` | Asks for another Le, then signs | Verified |
| `cloned()` | `ClonedInternalAuthenticate` | Signs with another private key than the one for its certificate, as a clone | `KeyPairInvalidCardMts7Exception` |
| `replayed()` | `ReplayedInternalAuthenticate` | Answers every challenge with the signature of the first one | Verified the first time, then `KeyPairInvalidCardMts7Exception` |
| `empty()` | `EmptyInternalAuthenticate` | Says success, but returns no signature | `KeyPairInvalidCardMts7Exception` |
| `wrongLength()` | `WrongLengthInternalAuthenticate` | Rejects every length | `UnexpectedCardResponseException` |
| `wrongLe()` | `WrongLeInternalAuthenticate` | Asks for another Le, then rejects that length | `UnexpectedCardResponseException` |
| `alwaysWrongLe()` | `AlwaysWrongLeInternalAuthenticate` | Asks for another Le every time | `UnexpectedCardResponseException` |
| `incomplete()` | `IncompleteInternalAuthenticate` | Says that there is more, but never returns it | `UnexpectedCardResponseException` |
| `incompleteAskingForLe()` | `IncompleteAskingForLeInternalAuthenticate` | Says that there is more, asks for another Le, then rejects that length | `UnexpectedCardResponseException` |
| `endless()` | `EndlessInternalAuthenticate` | Answers with nothing but that there is more, for as long as the reader asks | `UnexpectedCardResponseException`, after 256 GET RESPONSE commands |
| `lost()` | `LostInternalAuthenticate` | Does not respond | `IOException` |

### The certificate

What is wrong with the certificate is not a handler, but something which the card has: an option of `EmulatedMts7Card.newBuilder(issuer)`, before the handlers. These cards answer every command as a valid card does. For any other change to a certificate after it was signed, have the card return other bytes than `card.getResources().getMobileTicketBundle()`: `withGetMobileTicketBundle(mtb -> mtb.valid(changed))`.

| How | The certificate | Outcome |
| --- | --- | --- |
| `withSigner(issuer.impostor())` | Signed by someone else than the issuer which it names | `TrustChainInvalidCardMts7Exception` |
| `withChangedIssuerSignature()` | Changed after it was signed | `TrustChainInvalidCardMts7Exception` |
| `withLongerElementLengthEncoding()` | An element encoded with a longer length than needed: valid CBOR, but what the issuer signed cannot be reproduced. Anyone can encode a certificate like that | `UnsupportedElementEncodingMts7Exception` |
| `withMajorVersion("2")`, `withMajorVersion(null)` | Another major version (`v`) than 1, or none. The issuer signature does not cover `v`, so it can be changed in the certificate of a valid card | `InvalidCardMts7Exception` |
| `withKeyId(..)` | Names a key which the verifier has not heard of | `UnknownIssuerKeyInvalidCardMts7Exception` |
| `withIssuerId(..)` | Names an issuer which the verifier has not heard of | `UnknownIssuerKeyInvalidCardMts7Exception` |
| `withoutAlgorithm()`, `withoutTokenPublicKey()`, `withIssuerId(null)`, `withKeyId(null)` | Signed by the issuer, without something which MTS1 requires | `InvalidCardMts7Exception` (`NonCompliantIccKeyInvalidCardMts7Exception` without the token public key) |
| `withAlgorithm("HS256")` | Signed by the issuer, with an `alg` which MTS1 does not have | `InvalidCardMts7Exception` |
| `withIssuerId("1x")` | Signed by the issuer, with an issuer id which is not a number | `InvalidCardMts7Exception` |
| `withCurve("P-384")` | Signed by the issuer, with a curve which MTS7 does not have | `NonCompliantIccKeyInvalidCardMts7Exception` |
| `withKeyType("XX")` | Signed by the issuer, with a key type which MTS7 does not have | `NonCompliantIccKeyInvalidCardMts7Exception` |

### A card which is not valid, and stops responding

Here the backend and the device differ. The device has verified what it has read when the card stops responding, so the card is to blame for that, with the `IOException` suppressed. The backend verifies nothing of a card which was not completely read.

| The card | Backend | Device |
| --- | --- | --- |
| Forged (`withSigner(issuer.impostor())`), and `lost()` at INTERNAL AUTHENTICATE | `IOException` | `TrustChainInvalidCardMts7Exception` |
| Unknown issuer, and `lost()` at INTERNAL AUTHENTICATE | `IOException` | `UnknownIssuerKeyInvalidCardMts7Exception` |
| `withoutApplicationIdentifier()` at SELECT, and `lost()` at INTERNAL AUTHENTICATE | `IOException` | `InvalidCardMts7Exception` |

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
